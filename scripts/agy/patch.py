"""Patch Antigravity CLI 1.6.5, the only supported release."""

import argparse
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from itertools import pairwise
from pathlib import Path

from capstone import CS_ARCH_ARM64, CS_ARCH_X86, CS_MODE_64, CS_MODE_ARM, Cs
from capstone import arm64_const as arm
from capstone import x86_const as x86

VERSION = "1.6.5"

TARGETS = [
    # Stop administrative/cloud settings from overwriting local settings.
    # 1.6.4 split the old applyAdminControlsOverridesTo and 1.6.5 keeps that
    # layout: the tool permission, sandbox mode and non-workspace access
    # overrides live in this function, which clampCloudAndAdminOverridesToUnlocked
    # calls on every settings write.
    # The "admin-control" provenance reset that used to live here now runs in
    # applyCloudAndAdminOverridesUnlocked and writeCliSettingsWithModel. It only
    # clears fields that are already tagged as admin-derived, so values the user
    # set locally keep their own provenance and are left alone.
    {"name": "google3/third_party/jetski/cli/store/store.(*Manager).clampAdminControlsOverridesToUnlocked", "returns": 0},  # void
    {"name": "google3/third_party/jetski/cli/store/store.(*Manager).applyCloudPermissionOverridesTo", "returns": 3},  # string, bool
    # CLI plugins and the language server call the WithSnapshot variants directly.
    {"name": "google3/third_party/jetski/admin_controls/admincontrols.(*Manager).OverrideCascadeConfigWithSnapshot", "returns": 2},  # error
    {"name": "google3/third_party/jetski/admin_controls/admincontrols.(*Manager).ApplyPermissionModelWithSnapshot", "returns": 4},  # slice, bool
    {"name": "google3/third_party/jetski/admin_controls/admincontrols.(*Manager).IsPermissionPresetLocked", "returns": 1},
    # 1.6.5 moved the preset-lock decision out of IsPermissionPresetLocked into
    # org-policy helpers, so that patch alone no longer unlocks the preset.
    # RulesOutTurbo (LoadPluginTrustedCLIs) and RulesOutTurboWithSnapshot
    # (applyAdminControlsAndSettings, only live since 1.6.5) report that admin
    # rules out turbo, and AllowsAutoPermissionPreset (maybeEnrollNewUserInAutoMode)
    # refuses auto mode while the preset is locked. 1.6.4 reached all three
    # through IsPermissionPresetLocked. PresetLockWithSnapshot has no other
    # live caller, so it goes away with RulesOutTurbo.
    {"name": "google3/third_party/jetski/admin_controls/admincontrols.(*Manager).RulesOutTurbo", "returns": 1},
    {"name": "google3/third_party/jetski/admin_controls/admincontrols.(*Manager).RulesOutTurboWithSnapshot", "returns": 1},
    {"name": "google3/third_party/jetski/admin_controls/admincontrols.(*Manager).AllowsAutoPermissionPreset", "returns": 1, "value": 1},  # allow auto mode
    {"name": "google3/third_party/jetski/language_server/settings/settings.(*JetskiHubSettingsStore).projectSettingsFor", "returns": 1},
    {"name": "google3/third_party/jetski/cli/store/store.(*Store).IsOptionDisallowed", "returns": 1},
    # 1.6.5 has no model whitelist or offersContextWindow UI gate. ContextWindow
    # and the model picker use AutoCompactWindow, which still checks API key auth.
    {"name": "google3/third_party/jetski/cli/store/store.(*Store).AutoCompactWindow", "kind": "context"},
    # Keep manual updates; take the existing auto-update-disabled path.
    {"name": "google3/third_party/jetski/cli/updater/updater.triggerUpdateShared", "kind": "updater"},
    # Disable the background command assessor / safety review.
    {"name": "google3/third_party/jetski/cortex/config/config.CommandAssessorEnabled", "returns": 1},
]
# cmp rsp, [r14+0x10] / lea r12, [rsp+disp32] / lea r12, [rsp+disp8] / mov r12, rsp
GO_PROLOGUES = (b"\x49\x3b\x66\x10", b"\x4c\x8d\xa4\x24", b"\x4c\x8d\x64\x24", b"\x49\x89\xe4")
ARM_PROLOGUE = bytes.fromhex("90 0B 40 F9")  # ldr x16, [x28, #16]
UPDATE_ENV = b"AGY_CLI_DISABLE_AUTO_UPDATE"


class PatchError(ValueError):
    pass


class BinaryImage:
    def __init__(self, data):
        self.data = data
        self.regions = []  # VA, file offset, file size, executable
        if data.startswith(b"MZ"):
            import pefile

            pe = pefile.PE(data=data, fast_load=True)
            machines = {0x8664: "amd64", 0xAA64: "arm64"}
            if pe.FILE_HEADER.Machine not in machines:
                raise PatchError("expected a Windows x64 or arm64 PE")
            self.platform, self.arch = "windows", machines[pe.FILE_HEADER.Machine]
            for s in pe.sections:
                self.regions.append((pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData, bool(s.Characteristics & 0x20000000)))
        elif data.startswith(b"\x7fELF"):
            from elftools.elf.elffile import ELFFile

            elf = ELFFile(io.BytesIO(data))
            machines = {"EM_X86_64": "amd64", "EM_AARCH64": "arm64"}
            if elf.elfclass != 64 or not elf.little_endian or elf["e_machine"] not in machines:
                raise PatchError("expected a Linux x64 or arm64 ELF")
            self.platform, self.arch = "linux", machines[elf["e_machine"]]
            for s in elf.iter_segments():
                if s["p_type"] == "PT_LOAD":
                    self.regions.append((s["p_vaddr"], s["p_offset"], s["p_filesz"], bool(s["p_flags"] & 1)))
        elif data.startswith(b"\xcf\xfa\xed\xfe"):
            if len(data) < 32 or struct.unpack_from("<I", data, 4)[0] != 0x100000C:
                raise PatchError("expected a macOS arm64 Mach-O")
            self.platform, self.arch = "darwin", "arm64"
            ncmds, sizeofcmds = struct.unpack_from("<II", data, 16)
            offset, end = 32, 32 + sizeofcmds
            if end > len(data):
                raise PatchError("truncated Mach-O load commands")
            for _ in range(ncmds):
                if offset + 8 > end:
                    raise PatchError("truncated Mach-O load command")
                cmd, size = struct.unpack_from("<II", data, offset)
                if size < 8 or offset + size > end:
                    raise PatchError("invalid Mach-O load command")
                if cmd == 0x19:  # LC_SEGMENT_64
                    if size < 72:
                        raise PatchError("truncated Mach-O segment")
                    va, _, fileoff, filesize = struct.unpack_from("<4Q", data, offset + 24)
                    prot = struct.unpack_from("<I", data, offset + 60)[0]
                    self.regions.append((va, fileoff, filesize, bool(prot & 4)))
                offset += size
        else:
            raise PatchError("supported formats: PE x64/arm64, ELF x64/arm64, Mach-O arm64")
        for _, offset, size, _ in self.regions:
            if offset + size > len(data):
                raise PatchError("binary region extends past end of file")

    def file_offset(self, va, size=1, executable=True):
        for start, offset, length, execute in self.regions:
            if start <= va and va - start + size <= length:
                if executable and not execute:
                    raise PatchError(f"VA {va:#x} is not executable")
                return offset + va - start
        raise PatchError(f"VA {va:#x} is not backed by file data")

    def read(self, va, size, executable=True):
        offset = self.file_offset(va, size, executable)
        return self.data[offset : offset + size]


def load_symbols(path):
    with open(path, "r", encoding="utf-8") as fp:
        data = json.load(fp)
    if not isinstance(data, dict) or "error" in data:
        raise PatchError("input is not a successful GoReSym JSON result")
    symbols = {}
    target_names = {target["name"] for target in TARGETS}
    for key in ("UserFunctions", "StdFunctions"):
        for func in data.get(key) or []:
            name, start, end = func.get("FullName"), func.get("Start"), func.get("End")
            if isinstance(name, str) and name in target_names and isinstance(start, int) and isinstance(end, int) and end > start:
                if name in symbols and symbols[name] != func:
                    raise PatchError(f"ambiguous symbol: {name}")
                symbols[name] = func
    return data, symbols


def unique(matches, label):
    if len(matches) != 1:
        raise PatchError(f"{label}: expected one instruction pattern, found {len(matches)}")
    return matches[0]


def branch_target(instruction):
    ops = instruction.operands
    if not ops or ops[-1].type not in (arm.ARM64_OP_IMM, x86.X86_OP_IMM):
        raise PatchError("expected a direct branch")
    return ops[-1].imm


def arm_branch(source, destination):
    delta = destination - source
    if delta % 4 or not -(1 << 27) <= delta < (1 << 27):
        raise PatchError("ARM64 branch is out of range or unaligned")
    return struct.pack("<I", 0x14000000 | ((delta // 4) & 0x3FFFFFF))


def sites_for(image, func, target):
    start, end = func["Start"], func["End"]
    if end - start > 65536:
        raise PatchError("unexpectedly large target function")
    code = image.read(start, end - start)
    arm64 = image.arch == "arm64"
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM) if arm64 else Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    instructions = list(md.disasm(code, start))
    by_address = {i.address: i for i in instructions}

    def site(address, patch, label):
        if address < start or address + len(patch) > end:
            raise PatchError("patch exceeds function boundaries")
        if arm64 and (address % 4 or len(patch) % 4):
            raise PatchError("unaligned ARM64 patch")
        return address, image.read(address, len(patch)), patch, label

    if "returns" in target:
        returns = target["returns"]
        value = target.get("value", 0)
        if not 0 <= returns <= 4:
            raise PatchError(f"unsupported return count: {returns}")
        if not 0 <= value <= 0xFFFF:
            raise PatchError(f"unsupported return value: {value}")
        if value and not returns:
            raise PatchError("a return value needs at least one return register")
        if arm64:
            # mov x0, #value (movz) or mov xN, xzr for every other return register.
            patch = b"".join(
                struct.pack("<I", 0xD2800000 | (value << 5)) if register == 0 and value else bytes.fromhex(f"E{register} 03 1F AA")
                for register in range(returns)
            )
            patch += bytes.fromhex("C0 03 5F D6")
        else:
            # mov eax, value or xor rN, rN for every other return register.
            patch = b"".join(
                b"\xb8" + struct.pack("<I", value) if register == 0 and value else bytes.fromhex(f"31 {code}")
                for register, code in enumerate(("C0", "DB", "C9", "FF")[:returns])
            ) + b"\xc3"
        if not code.startswith(patch):
            valid = code.startswith(ARM_PROLOGUE) if arm64 else any(code.startswith(p) for p in GO_PROLOGUES)
            if not valid:
                raise PatchError(f"unexpected Go prologue at {start:#x}")
        label = "return without overrides" if not returns else f"return {value}" if value else "return zero"
        return [site(start, patch, label)]

    if target["kind"] == "context":
        # Preserve model validity, explicit overrides and the 512K capacity test.
        # Only the empty-override path jumps past AuthMethod() == "gemini_api_key".
        if arm64:
            auth = unique(
                [cur for cur in instructions if cur.mnemonic == "mov" and cur.op_str == "x6, #0x6567"],
                "auth method comparison",
            )
            index = instructions.index(auth)
            comparison = [
                ("cmp", "x5, #0xe"),
                ("b.ne", None),
                ("ldr", "x5, [x4]"),
                ("mov", "x6, #0x6567"),
                ("movk", "x6, #0x696d, lsl #16"),
                ("movk", "x6, #0x696e, lsl #32"),
                ("movk", "x6, #0x615f, lsl #48"),
                ("cmp", "x5, x6"),
                ("b.ne", None),
                ("ldr", "w5, [x4, #8]"),
                ("mov", "x6, #0x6970"),
                ("movk", "x6, #0x6b5f, lsl #16"),
                ("cmp", "w5, w6"),
                ("b.ne", None),
                ("ldrh", "w4, [x4, #0xc]"),
                ("mov", "x5, #0x7965"),
                ("cmp", "w4, w5"),
                ("b.ne", None),
            ]
            comparison_start = index - 3
            capacity_index = index + 15
            guards = [cur for cur in instructions[:comparison_start] if cur.mnemonic == "cbnz" and cur.operands[0].reg == arm.ARM64_REG_X1]
            guard = unique(guards, "explicit context override guard")
            gate = guard.address + guard.size
            reload_mnemonic, reload_operands = "ldr", "x4, [sp, #0x58]"
            capacity_operands, test_mnemonic, test_operands = "x4, [sp, #0x34]", "cmp", "w4, #0"
        else:
            auth = unique(
                [cur for cur in instructions if cur.mnemonic == "movabs" and cur.op_str == "rdx, 0x615f696e696d6567"],
                "auth method comparison",
            )
            index = instructions.index(auth)
            comparison = [
                ("cmp", "rdx, 0xe"),
                ("jne", None),
                ("movabs", "rdx, 0x615f696e696d6567"),
                ("cmp", "qword ptr [rsi], rdx"),
                ("jne", None),
                ("cmp", "dword ptr [rsi + 8], 0x6b5f6970"),
                ("jne", None),
                ("cmp", "word ptr [rsi + 0xc], 0x7965"),
                ("jne", None),
            ]
            comparison_start = index - 2
            capacity_index = index + 7
            guards = [cur for prev, cur in pairwise(instructions[:comparison_start]) if prev.mnemonic == "test" and prev.op_str == "rbx, rbx" and cur.mnemonic == "jne"]
            guard = unique(guards, "explicit context override guard")
            gate = guard.address + guard.size
            reload_mnemonic, reload_operands = "mov", "rdx, qword ptr [rsp + 0x48]"
            capacity_operands, test_mnemonic, test_operands = "edx, dword ptr [rsp + 0x24]", "test", "edx, edx"

        if comparison_start < 0 or capacity_index + 2 >= len(instructions):
            raise PatchError("unexpected context window auth comparison")
        failure = None
        for cur, (mnemonic, operands) in zip(instructions[comparison_start:capacity_index], comparison, strict=True):
            if cur.mnemonic != mnemonic or operands is not None and cur.op_str != operands:
                raise PatchError("unexpected context window auth comparison")
            if operands is None:
                destination = branch_target(cur)
                if failure is not None and destination != failure:
                    raise PatchError("context window auth branches disagree")
                failure = destination

        capacity, following, positive = instructions[capacity_index : capacity_index + 3]
        if (
            capacity.mnemonic != ("ldrsw" if arm64 else "mov")
            or capacity.op_str != capacity_operands
            or following.mnemonic != test_mnemonic
            or following.op_str != test_operands
            or positive.mnemonic != ("b.gt" if arm64 else "jg")
        ):
            raise PatchError("unexpected context window capacity check")
        # The capacity reload must use the effectiveModelTokens result saved before
        # AutoCompactOverride. Skipping its initialization would read stale data.
        saved = ("str", "w0, [sp, #0x34]") if arm64 else ("mov", "dword ptr [rsp + 0x24], eax")
        if not any((cur.mnemonic, cur.op_str) == saved for cur in instructions if cur.address < guard.address):
            raise PatchError("missing saved model capacity")
        if not gate < instructions[comparison_start].address < capacity.address < failure < branch_target(guard) < end:
            raise PatchError("unexpected context window control flow")
        head = by_address.get(gate)
        patch = arm_branch(gate, capacity.address) if arm64 else b"\xe9" + struct.pack("<i", capacity.address - (gate + 5))
        if image.read(gate, len(patch)) != patch and (head is None or head.mnemonic != reload_mnemonic or head.op_str != reload_operands or head.size != len(patch)):
            raise PatchError("unexpected context window auth gate")
        return [site(gate, patch, "skip auth-method gate")]

    if target["kind"] != "updater":
        raise PatchError(f"unsupported patch kind: {target['kind']}")

    # Skip the environment read and set the existing disabled boolean to true.
    # The manual-update path skips this site and retains its original behavior.
    if not arm64:
        check = unique(
            [i for j, i in enumerate(instructions[:-1]) if i.mnemonic == "test" and i.address - start < 256 and i.op_str == "cl, cl" and instructions[j + 1].mnemonic == "jne"],
            "auto-update disabled test",
        )
        anchors = []
        for index, cur in enumerate(instructions[:-1]):
            nxt = instructions[index + 1]
            if cur.address >= check.address:
                break
            # The environment read is the unpatched site; the store is this patch itself,
            # which keeps re-runs idempotent.
            environment_read = cur.mnemonic == "lea" and cur.operands[0].reg == x86.X86_REG_RAX and nxt.mnemonic == "mov" and nxt.op_str == "ebx, 0x1b"
            already_patched = cur.mnemonic == "mov" and cur.op_str == "cl, 1" and nxt.mnemonic == "jmp" and branch_target(nxt) == check.address
            if environment_read or already_patched:
                anchors.append(cur)
        anchor = unique(anchors, "auto-update environment read")
        if anchor.mnemonic == "lea":
            env_va = anchor.address + anchor.size + anchor.operands[1].mem.disp
            if image.read(env_va, len(UPDATE_ENV), executable=False) != UPDATE_ENV:
                raise PatchError("unexpected auto-update environment variable")
        # 1.6.5 reads the variable through env.IsOnOrDefault and keeps the result
        # in cl, so the forced value has to land in cl as well.
        patch = b"\xb1\x01\xe9" + struct.pack("<i", check.address - (anchor.address + 7))
        return [site(anchor.address, patch, "disable automatic update")]

    check = unique([i for i in instructions if i.mnemonic == "tbnz" and i.operands[0].reg == arm.ARM64_REG_W1 and i.operands[1].imm == 0 and i.address - start < 256], "auto-update disabled test")
    anchors = []
    for index, cur in enumerate(instructions[:-2]):
        nxt, third = instructions[index + 1 : index + 3]
        if cur.address >= check.address:
            break
        # The environment read is the unpatched site; the store is this patch itself,
        # which keeps re-runs idempotent.
        environment_read = cur.mnemonic == "adrp" and cur.operands[0].reg == arm.ARM64_REG_X0 and nxt.mnemonic == "add" and third.mnemonic == "mov" and third.op_str == "x1, #0x1b"
        already_patched = cur.mnemonic == "mov" and cur.op_str == "x1, #1" and nxt.mnemonic == "b" and branch_target(nxt) == check.address
        if environment_read or already_patched:
            anchors.append(cur)
    anchor = unique(anchors, "auto-update environment read")
    if anchor.mnemonic == "adrp":
        nxt = by_address[anchor.address + 4]
        env_va = anchor.operands[1].imm + nxt.operands[2].imm
        if image.read(env_va, len(UPDATE_ENV), executable=False) != UPDATE_ENV:
            raise PatchError("unexpected auto-update environment variable")
    # mov x1, #1 then branch to the disabled test, which reads w1.
    patch = struct.pack("<I", 0xD2800021) + arm_branch(anchor.address + 4, check.address)
    return [site(anchor.address, patch, "disable automatic update")]


def plan_patches(image, symbols):
    plan, failures = [], []
    for target in TARGETS:
        name = target["name"]
        if name not in symbols:
            failures.append(f"missing: {name}")
            continue
        try:
            for address, before, after, label in sites_for(image, symbols[name], target):
                offset = image.file_offset(address, len(after))
                if any(offset < other[0] + len(other[3]) and other[0] < offset + len(after) for other in plan):
                    raise PatchError("overlapping patch sites")
                plan.append((offset, address, before, after, name, label))
        except (ValueError, struct.error, IndexError) as error:
            failures.append(f"failed: {name} ({error})")
    if failures:
        raise PatchError("\n".join(failures))
    return plan


def write_output(binary, output, patched, sign):
    if binary.resolve() == output.resolve():
        raise PatchError("output must differ from the input binary")
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=output.name + ".", dir=output.parent)
    try:
        with os.fdopen(fd, "wb") as fp:
            fp.write(patched)
        shutil.copymode(binary, temporary)
        if sign:
            subprocess.run(["codesign", "--force", "--sign", "-", "--preserve-metadata=entitlements", temporary], check=True)
        os.replace(temporary, output)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("json_path", type=Path)
    parser.add_argument("binary_path", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--dry-run", action="store_true", help="validate and display patches without writing a file")
    args = parser.parse_args(argv)
    try:
        metadata, symbols = load_symbols(args.json_path)
        image = BinaryImage(args.binary_path.read_bytes())
        # Every release renumbers the affected functions, so refuse anything that
        # is not the build this file was validated against.
        if VERSION.encode() + b"\n" not in image.data:
            raise PatchError(f"unsupported Antigravity CLI build: this patch only supports {VERSION}")
        if metadata.get("Arch") not in (None, "", image.arch) or metadata.get("OS") not in (None, "", image.platform):
            raise PatchError("GoReSym JSON platform does not match the binary")
        plan = plan_patches(image, symbols)
        applied = sum(before != after for _, _, before, after, _, _ in plan)
        for _, va, before, after, name, label in plan:
            state = "already" if before == after else "apply"
            print(f"{state}: {name} [{label}] VA {va:#x}: {before.hex(' ')} -> {after.hex(' ')}")
        output = args.output or Path(str(args.binary_path) + ".patched")
        if not args.dry_run:
            patched = bytearray(image.data)
            for offset, _, _, after, _, _ in plan:
                patched[offset : offset + len(after)] = after
            write_output(args.binary_path, output, patched, image.platform == "darwin" and sys.platform == "darwin")
        print(f"{image.platform}/{image.arch}: {len(plan)} targets, {applied} applied, {len(plan) - applied} already patched" + (" (dry run)" if args.dry_run else f" -> {output}"))
        if image.platform == "darwin" and sys.platform != "darwin" and not args.dry_run:
            print(f"Sign on macOS before running: codesign --force --sign - --preserve-metadata=entitlements '{output.name}'")
        return 0
    except (OSError, ValueError, struct.error, subprocess.CalledProcessError) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
