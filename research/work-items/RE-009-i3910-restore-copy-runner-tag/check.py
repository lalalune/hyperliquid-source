#!/usr/bin/env python3
"""Check the node #115 call edges behind run_evm_checkpoint_restore. Static: the target is only read."""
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
    # Restore 0x44681e0: all three directory copies call 0x15028f0 with the cp -al flag set.
    0x4468374: ("mov", "eax, 1", "live copy (zero mode) -al"),
    0x4468379: ("call", "qword ptr [0x64e0a18]", "live copy (zero mode)"),
    0x44684D7: ("mov", "eax, 1", "backup copy -al"),
    0x44684DC: ("call", "qword ptr [0x64e0a18]", "backup copy"),
    0x44686FB: ("mov", "eax, 1", "live copy (checkpoint mode) -al"),
    0x4468700: ("call", "qword ptr [0x64e0a18]", "live copy (checkpoint mode)"),
    # Directory copy 0x15028f0: tag 2, then the runner.
    0x1502A75: ("mov", "byte ptr [rsp + 0xb8], 2", "copy tag 2"),
    0x1502A95: ("call", "qword ptr [0x64e0a20]", "copy runner call"),
    # Staged write 0x15024a0: name, staged path, write, then the move 0x1502da0.
    0x15024CF: ("call", "qword ptr [0x64e0978]", "staged-file name"),
    0x150252E: ("call", "qword ptr [0x64e09f0]", "staging path 0x1502f90"),
    0x150264B: ("call", "qword ptr [0x64e0a00]", "move 0x1502da0"),
    # Move 0x1502da0: tag 0, then the runner.
    0x1502E81: ("mov", "byte ptr [rsp + 0xf8], 0", "move tag 0"),
    0x1502E91: ("call", "qword ptr [0x64e0a20]", "move runner call"),
    # Runner 0x1535fd0 draws its own output name before the tag test.
    0x1535FF8: ("call", "qword ptr [0x64e0978]", "runner output name"),
}

SLOTS = {
    0x64E0A18: 0x15028F0,  # directory copy
    0x64E0A20: 0x1535FD0,  # shell runner
    0x64E0A00: 0x1502DA0,  # move
    0x64E0978: 0x1501360,  # name generator
    0x64E09F0: 0x1502F90,  # staging path
}

FDES = [(0x15028F0, 0x1502B78), (0x1502DA0, 0x1502F82), (0x15024A0, 0x15026D1), (0x1535FD0, 0x153661E)]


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
        got = (insn.mnemonic, resolve(insn)) if insn else None
        if got != (mnemonic, operands):
            bad.append(f"{address:#x} {what}: {got}")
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
    for start, end in FDES:
        fde = image.exact_fde(start)
        if not fde or (fde[0], fde[1]) != (start, end):
            sys.exit(f"FDE {start:#x}..{end:#x}: {fde}")
    print(f"{len(CODE)} instruction anchors, {len(SLOTS)} slots and {len(FDES)} FDEs match")
    offsets = [at(address) + 1 for address in CODE]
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
