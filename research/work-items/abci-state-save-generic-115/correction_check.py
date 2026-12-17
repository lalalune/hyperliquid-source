#!/usr/bin/env python3
"""Re-derive the 2026-12-17 correction to this packet's callee role names.

0x1502DA0 (called "rename" here) renders and runs an external `mv`, and
0x1502F90 (called the "join") stages below the configured base, not beside
the destination. Reads the pinned #115 image through the ELF, FDE and
relocation reader of RE-009-node115-restore-publication-staging; never runs
it. Prints one line per fact and exits nonzero on the first mismatch.
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = ROOT / "research/work-items/RE-009-node115-restore-publication-staging/verify.py"
spec = importlib.util.spec_from_file_location("publication_verify", SOURCE)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

TEXT = v.TEXT
FACTS = {
    # 0x15024A0 calls the two helpers through their relocated slots.
    0x150252E: ("slot", 0x64E09F0, 0x1502F90),
    0x150264B: ("slot", 0x64E0A00, 0x1502DA0),
    # 0x1502DA0: metadata of the staged path, then `mv` staged destination.
    0x1502DCF: ("slot", 0x64E0930, 0x5C9C810),
    0x1502E07: ("lea", "rax", 0x465A0C),
    0x1502E13: (TEXT, "mov qword ptr [rsp + 0x38], 2"),
    0x1502E49: ("call", 0x15B0450),
    0x1502E91: ("slot", 0x64E0A20, 0x1535FD0),
    # 0x1502F90: base = global 0x64F06C0 + 0x18, `{}/{}/{}` with `tmp`.
    0x1502FB4: ("lea", "rax", 0x465A0E),
    0x1502FCF: ("load", "r14", 0x64E0918, 0x64F06C0),
    0x1502FE2: (TEXT, "add r14, 0x18"),
    0x1503022: ("lea", "rsi", 0x440E47),
    0x150312D: ("lea", "rsi", 0x438859),
    # Runner 0x1535FD0 waits for the shell child.
    0x15362FA: ("call", 0x5C94A80),
}
DATA = {
    0x465A0C: b"mvtmp",
    0x440E47: b"\xc0\x01/\xc0\x01/\xc0\x00",
    0x438859: b"\x05/tmp/\xc0\x00",
    0x44B7F0: b"\x1cfu_write_string_to_file_tmp/\xc0\x00",
}
BODIES = {0x15024A0: 0x15026D1, 0x1502DA0: 0x1502F82, 0x1502F90: 0x1503323, 0x1535FD0: 0x153661E}
FORBIDDEN = ("rename", "renameat", "renameat2", "fsync", "fdatasync", "sync_file_range", "syncfs")


def main():
    img = v.Image(ROOT / "artifacts/node/115/hl-node")
    for start, end in BODIES.items():
        v.require(img.exact(start) == end, f"FDE {start:#x}..{end:#x}")
    for pc, fact in sorted(FACTS.items()):
        start = next(s for s, e in BODIES.items() if s <= pc < e)
        ins = {i.address: i for i in img.sweep(start)}
        v.require(pc in ins, f"instruction boundary {pc:#x}")
        v.require(img.valid(pc, bytes(ins[pc].bytes), fact), f"fact {pc:#x} {fact}")
        print(f"{pc:#x} {ins[pc].mnemonic} {ins[pc].op_str} ok")
    for va, blob in sorted(DATA.items()):
        v.require(img.read(va, len(blob)) == blob, f"data {va:#x}")
        print(f"{va:#x} {blob!r} ok")
    v.require(v.render(DATA[0x440E47], ["{base}", "tmp", "{relative}"]) == "{base}/tmp/{relative}",
              "primary template")
    for start in (0x15024A0, 0x1502DA0, 0x1502F90):
        targets = []
        for i in img.sweep(start):
            direct = i.operands and i.operands[0].type == v.X86.X86_OP_IMM
            if i.mnemonic == "call" or (i.mnemonic == "jmp" and not direct):
                targets.append(img.describe(i))
        hit = [t for t in targets if any(t in (f"plt:{n}", f"import:{n}") for n in FORBIDDEN)]
        v.require(not hit, f"{start:#x} calls {hit}")
        print(f"{start:#x}: no rename or sync call among {len(targets)} call/indirect-jump targets")
    print("correction facts: 13 instructions, 4 data, 4 bodies; 0x1502da0 runs mv, it is not a rename")


if __name__ == "__main__":
    main()
