#!/usr/bin/env python3
"""Check the node #115 bytes behind the shell runner output-tag README. Static: the target is only read."""
import hashlib
import pathlib
import re
import sys

import capstone

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# One instruction per anchor: mnemonic and capstone operand text, RIP-relative targets made absolute.
CODE = {
    # Runner 0x1535fd0: the tag byte, then a name and the shell_rs_out path before any text test.
    0x1535FE9: ("movzx", "ebp, byte ptr [rdi + 0x18]", "output tag"),
    0x1535FF8: ("call", "qword ptr [0x64e0978]", "generated name"),
    0x153604C: ("call", "qword ptr [0x64e09f0]", "staging path 0x1502f90"),
    0x1536072: ("call", "qword ptr [0x64e0028]", "ensure_dirs 0x15020f0"),
    0x15360E5: ("call", "0x1531e30", "2>&1 test precedes the tag"),
    0x1536100: ("cmp", "byte ptr [r14], 0x28", "starts with ("),
    0x153610A: ("cmp", "byte ptr [r14 + r12 - 1], 0x29", "ends with )"),
    # Nonzero tag: template 0x466ac0 with the input String and the output path.
    0x153611B: ("test", "bpl, bpl", "tag zero?"),
    0x153611E: ("je", "0x153617f", "tag 0: /dev/null template"),
    0x1536128: ("lea", "rax, [0x1500960]", "arg 0: input String Display"),
    0x1536137: ("mov", "qword ptr [rsp + 0xb0], r15", "arg 1: output path"),
    0x153613F: ("mov", "qword ptr [rsp + 0xb8], rbx", "arg 1 formatter 0x1531e10"),
    0x1536003: ("lea", "rbx, [0x1531e10]", "rbx = str Display of a String"),
    0x1536147: ("lea", "rsi, [0x466ac0]", "capture template"),
    0x153615B: ("call", "qword ptr [0x64df6e8]", "alloc::fmt::format"),
    0x1536174: ("mov", "r15b, 1", "capture text owned"),
    0x1536190: ("lea", "rsi, [0x44e478]", "tag 0 template"),
    # Tag 2 forces the build_mode LazyLock after the argument list, before Command::new.
    0x15361F1: ("lea", "rax, [0x466ada]", "-c"),
    0x1536208: ("cmp", "bpl, 2", "tag 2?"),
    0x153620C: ("jne", "0x153621c", "other tags skip the force"),
    0x153620E: ("mov", "eax, dword ptr [0x64f01d8]", "Once state"),
    0x1536214: ("test", "eax, eax", "complete is 0"),
    0x1536216: ("jne", "0x15364af", "force"),
    0x15364AF: ("lea", "rax, [0x64f01c0]", "LazyLock cell"),
    0x15364C8: ("lea", "rdi, [0x64f01d8]", "Once"),
    0x15364CF: ("lea", "rcx, [0x63fe250]", "init closure vtable"),
    0x15364E5: ("mov", "esi, 1", "ignore poisoning"),
    0x15364EA: ("call", "qword ptr [0x64df9f0]", "Once::call"),
    0x15364F0: ("jmp", "0x153621c", "back to Command::new"),
    0x153621C: ("lea", "rsi, [0x466adc]", "/bin/sh"),
    0x1536230: ("call", "qword ptr [0x64e0ee0]", "Command::new"),
    # Output path Display 0x1531e10: str Display of the String bytes, no quoting.
    0x1531E13: ("mov", "rsi, qword ptr [rdi + 8]", "String pointer"),
    0x1531E1E: ("jmp", "qword ptr [0x64df720]", "str Display"),
    # The accessor 0x1560a40 and the LazyLock init closure 0x155fd80 use the same cell.
    0x1560A40: ("mov", "eax, dword ptr [0x64f01d8]", "accessor Once state"),
    0x1560A4A: ("mov", "rax, qword ptr [0x64f01c8]", "accessor String pointer"),
    0x155FDA2: ("call", "qword ptr [rbx]", "call the stored init fn"),
    # Callers' tags.
    0x1502A75: ("mov", "byte ptr [rsp + 0xb8], 2", "directory copy 0x15028f0 tag 2"),
    0x1502A95: ("call", "qword ptr [0x64e0a20]", "directory copy runner call"),
    0x1502E81: ("mov", "byte ptr [rsp + 0xf8], 0", "move 0x1502da0 tag 0"),
    0x1506280: ("mov", "byte ptr [rsp + 0xb8], 2", "LZ4 preflight tag 2"),
    0x15062A8: ("cmp", "byte ptr [rsp + 0x5c], 0", "LZ4 preflight flag"),
    0x15062AD: ("je", "0x15062b7", "flag clear keeps 2"),
    0x15062AF: ("mov", "byte ptr [rsp + 0xb8], 0", "flag set: tag 0"),
    0x15062BF: ("call", "qword ptr [0x64e0a20]", "LZ4 preflight runner call"),
}

DATA = {
    # `(` {0} `) > ` {1} ` 2>&1 && rm ` {1 explicit}
    0x466AC0: b"\x01(\xc0\x04) > \xc0\x0c 2>&1 && rm \xc8\x01\x00",
    0x44E478: b"\x01(\xc0\x12) > /dev/null 2>&1\x00",
    0x446BB2: b"\x0dshell_rs_out/\xc0\x00",
    0x466ADA: b"-c/bin/sh",
    # .data: LazyLock cell (init fn pointer slot, value words), then Once state 3 (incomplete).
    0x64F01C8: b"\x00" * 16 + b"\x03\x00\x00\x00",
}

SLOTS = {
    0x64E0A20: 0x1535FD0,  # shell runner
    0x64F01C0: 0x1568DE0,  # build_mode initializer, stored in the LazyLock cell
    0x63FE270: 0x155FD80,  # init closure call_once
    0x64E09F0: 0x1502F90,  # staging path
    0x64E0028: 0x15020F0,  # ensure_dirs
    0x64DF720: 0x167FA70,  # str Display
    0x64DF6E8: 0x141E3A0,  # alloc::fmt::format
}


def resolve(insn) -> str:
    end = insn.address + insn.size
    return re.sub(r"\[rip ([+-]) (0x[0-9a-f]+|\d+)\]",
                  lambda m: f"[{end + (1 if m[1] == '+' else -1) * int(m[2], 0):#x}]", insn.op_str)


def check(data, at, slots) -> list[str]:
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    bad = []
    for address, (mnemonic, operands, what) in CODE.items():
        o = at(address)
        insn = next(md.disasm(bytes(data[o : o + 16]), address), None)
        if ((insn.mnemonic, resolve(insn)) if insn else None) != (mnemonic, operands):
            got = (insn.mnemonic, resolve(insn)) if insn else None
            bad.append(f"{address:#x} {what}: {got}")
    for address, want in DATA.items():
        o = at(address)
        if bytes(data[o : o + len(want)]) != want:
            bad.append(f"data {address:#x}")
    for slot, target in SLOTS.items():
        if slots.get(slot) != target:
            bad.append(f"slot {slot:#x} is not {target:#x}")
    return bad


def main() -> int:
    image = x86_115.load_image()
    data = image.blob
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    at = image.offset
    slots = image.relative()
    if bad := check(data, at, slots):
        sys.exit("\n".join(bad))
    for start, end in [(0x1535FD0, 0x153661E), (0x1568DE0, 0x156971C)]:
        fde = image.exact_fde(start)
        if not fde or (fde[0], fde[1]) != (start, end):
            sys.exit(f"FDE {start:#x}..{end:#x}: {fde}")
    print(f"{len(CODE)} instruction anchors, {len(DATA)} data records, {len(SLOTS)} slots and 2 FDEs match")
    # Controls: every changed byte and every moved slot must be reported exactly once.
    offsets = [at(address) + 1 for address in CODE]
    offsets += [at(address) + len(want) - 1 for address, want in DATA.items()]
    changed = bytearray(data)
    for offset in offsets:
        changed[offset] ^= 1
        if len(check(changed, at, slots)) != 1:
            sys.exit(f"a changed byte at {offset:#x} was not reported once")
        changed[offset] ^= 1
    for slot in SLOTS:
        moved = dict(slots)
        moved[slot] += 1
        if len(check(data, at, moved)) != 1:
            sys.exit(f"a moved slot {slot:#x} was not reported once")
    print(f"controls: {len(offsets)} one-bit changes and {len(SLOTS)} moved slots each reported once")
    return 0


if __name__ == "__main__":
    sys.exit(main())
