#!/usr/bin/env python3
"""RE-011 #3922: re-derive the eth_getLogs scan facts from the pinned node #115 bytes.

Static checks (FDE extents, call and GOT targets, immediates, .rodata strings), then the
interpreted vectors with their seed and mutation controls (scan.py --check), and the share of
each scan function's instructions the vectors execute. Nothing is executed.

    python3 -B research/work-items/RE-011-i3922-get-logs-scan/verify.py
"""

import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE))
import x86_115 as x  # noqa: E402

FDES = {  # .eh_frame FDE start -> end
    0x2A2CB70: 0x2A2F0C7,  # eth_getLogs request poll (scan from 0x2a2d637)
    0x16BFFA0: 0x16C0596,  # per-block log collector
    0x1450AD0: 0x1450BFB,  # Filter log predicate
    0x1452520: 0x145264B,  # address set lookup
    0x1452650: 0x145277E,  # topic set lookup
    0x1452D50: 0x1453136,  # address bloom builder
    0x1452780: 0x14528D7,  # topic bloom builder
    0x144F960: 0x144FB4B,  # bloom accrue (keccak-asm absorb/squeeze)
    0x17024E0: 0x1702680,  # jsonrpsee error object builder
    0x5C84210: 0x5C842D6,  # Timespec::sub_timespec
    0x15ED960: 0x15EDB81,  # Duration::from_secs_f64
}
CALLS = {  # call site -> direct target
    0x2A2D63C: 0x5C842E0, 0x2A2D6ED: 0x1452D50, 0x2A2D70A: 0x1452780, 0x2A2DAFE: 0x5C842E0,
    0x2A2DB39: 0x5C84210, 0x2A2DC3C: 0x2A0ACC0, 0x16C01E4: 0x1756F50, 0x16C0497: 0x17024E0,
    0x1450AFE: 0x1452520, 0x1450B2D: 0x1452650, 0x1450B6C: 0x1452650, 0x1450B8F: 0x1452650,
    0x1450BB9: 0x1452650,
}
GOT = {  # indirect call slot -> R_X86_64_RELATIVE target
    0x64E21C8: 0x16BFFA0,  # called at 0x2a2e341 with the results Vec, budget, Filter and block
    0x64DFBB8: 0x1450AD0,  # called at 0x16c0152 per log
    0x64E0F70: 0x15ED960,  # called at 0x2a2e61b on the timeout path
    0x64E21D0: 0x16E0B00,  # Vec<Log>::grow_one at 0x16c03c1
    0x64DFA78: 0x64FFE90,  # foldhash global seeds (.bss)
}
BYTES = {
    0x2A2D67E: "49 c7 84 24 c8 05 00 00 00 00 10 00",  # budget 0x100000 at state +0x5c8
    0x2A2D70F: "49 c7 84 24 00 06 00 00 04 00 00 00",  # step_by(5): stored step - 1
    0x2A2DBB5: "48 83 c0 04",                          # chunk end = start + 4 (saturating)
    0x2A2E62B: "40 b5 1a",                             # movb $0x1a, %bpl (timeout error tag)
    0x16C006E: "48 83 f9 03",                          # toBlock tag 3 (earliest): no logs
    0x16C016E: "48 01 c9",                             # 2 x data length
    0x16C0171: "48 81 c1 00 01 00 00",                 # + 256
    0x16C018A: "ba 42 00 00 00",                       # 66 per topic
    0x16C048F: "be f8 82 ff ff",                       # -32008
    0x16C04DA: "c6 07 24",                             # movb $0x24, (%rdi) (error tag 36)
    0x1450BF3: "4d 39 f7 0f 94 c0",                    # cmpq %r14, %r15; sete: every topic consumed
}
STRINGS = {
    0x448D8A: b"\x16Exceeded max limit of \xc0\x00",
    0x47C3CD: b"Response is too big",
}
U64 = {0x4595C8: 0x100000}  # Display argument of the data member
SCAN_FUNCTIONS = (0x16BFFA0, 0x1450AD0, 0x1452520, 0x1452650)


def main():
    image = x.load_image()
    blob = image.blob
    failures = []

    def check(ok, text):
        print(("ok   " if ok else "FAIL ") + text)
        if not ok:
            failures.append(text)

    for start, end in FDES.items():
        check(image.fde(start) == (start, end), "FDE %#x..%#x" % (start, end))
    for site, target in CALLS.items():
        row = x.decode(lambda va, n: bytes(blob[image.offset(va):image.offset(va) + n]), site)
        check(row.op == "call" and row.target == target, "call at %#x -> %#x" % (site, target))
    relative = image.relative()
    for slot, target in GOT.items():
        check(relative.get(slot) == target, "RELATIVE %#x -> %#x" % (slot, target))
    for va, text in BYTES.items():
        want = bytes.fromhex(text)
        check(bytes(blob[image.offset(va):image.offset(va) + len(want)]) == want, "bytes at %#x: %s" % (va, text))
    for va, want in STRINGS.items():
        check(bytes(blob[image.offset(va):image.offset(va) + len(want)]) == want, "string at %#x %r" % (va, want))
    for va, value in U64.items():
        got = int.from_bytes(blob[image.offset(va):image.offset(va) + 8], "little")
        check(got == value, "u64 at %#x = %d" % (va, value))

    run = subprocess.run([sys.executable, "-B", str(HERE / "scan.py"), "--check"], capture_output=True, text=True)
    sys.stdout.write(run.stdout)
    check(run.returncode == 0, "scan.py --check")

    import scan  # noqa: E402
    seen = set()
    for case in scan.vectors():
        s = scan.Scan(image)
        s.run(case)
        seen |= s.m.seen
    for start in SCAN_FUNCTIONS:
        end = image.fde(start)[1]
        rows = x.decode_range(image, start, end)
        hit = sum(1 for row in rows if row.va in seen)
        print("coverage %#x..%#x: %d of %d instructions executed" % (start, end, hit, len(rows)))
    print("FAILED: %d" % len(failures) if failures else "all checks passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
