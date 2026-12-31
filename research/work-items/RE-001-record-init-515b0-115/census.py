#!/usr/bin/env python3
"""Direct-call / tail-jump census and stored-reference census.

Target: the record initializer 0x5d515b0.
Scans the executable LOAD segment of work/hl-node-115.bin for E8 (call)
and E9 (jmp) rel32 sites whose target is the routine, then confirms
each candidate by re-disassembling the site with objdump. The scan
walks E8/E9 byte positions with bytes.find (same candidate set as a
byte-by-byte walk, without the byte-by-byte cost). Also scans
relocation addends for stored references to the routine.
Run from the repository root.

Usage: python3 census.py  (prints the census; exits non-zero on surprise)
"""
import struct
import subprocess
import sys

BIN = "work/hl-node-115.bin"
EXEC = [(0x1418300, 0x1419300, 0x4FD88A0)]
TARGETS = [0x5D515B0]
EXPECTED = {
    0x5D515B0: [(0x5D69632, "call"), (0x5D69D49, "call"),
                (0x5D6A7C9, "call"), (0x5D6B017, "call"),
                (0x5D6B691, "call"), (0x5D73818, "call"),
                (0x5D779E7, "call"), (0x5D77AB8, "call"),
                (0x5D7F748, "call"), (0x5E6B60C, "call"),
                (0x5E6D9AB, "call"), (0x5F8A135, "call"),
                (0x5F8A274, "call"), (0x5F8A414, "call"),
                (0x5F8A9B8, "call"), (0x5F95DFA, "call"),
                (0x5F960ED, "call")],
}
EXPECTED_RELOCS = {
    0x5D515B0: [],
}


def main() -> None:
    data = open(BIN, "rb").read()
    ok = True
    for target in TARGETS:
        cands = []
        for off, base, size in EXEC:
            seg = data[off:off + size]
            for op in (0xE8, 0xE9):
                i = seg.find(bytes([op]))
                while i != -1:
                    if i + 5 <= len(seg):
                        rel = struct.unpack_from("<i", seg, i + 1)[0]
                        if base + i + 5 + rel == target:
                            cands.append((base + i, op))
                    i = seg.find(bytes([op]), i + 1)
        confirmed = []
        for va, op in cands:
            out = subprocess.run(
                ["objdump", "-d", f"--start-address={va:#x}",
                 f"--stop-address={va + 6:#x}", BIN],
                capture_output=True, text=True).stdout
            for line in out.splitlines():
                if (f"{va:x}:" in line and f"{target:x}" in line
                        and ("call" in line or "jmp" in line)):
                    confirmed.append((va, "call" if op == 0xE8 else "jmp"))
        print(f"{target:#x}: {len(confirmed)} sites", flush=True)
        for va, kind in confirmed:
            print(f"  {va:#x} {kind}", flush=True)
        if confirmed != EXPECTED[target]:
            print(f"  MISMATCH vs recorded census: {EXPECTED[target]}", flush=True)
            ok = False
    relocs = subprocess.run(["readelf", "-r", BIN],
                            capture_output=True, text=True).stdout
    for target, expected in EXPECTED_RELOCS.items():
        hits = []
        for ln in relocs.splitlines():
            f = ln.split()
            if len(f) >= 4 and f[-1] == f"{target:x}":
                try:
                    hits.append((int(f[0], 16), int(f[-1], 16)))
                except ValueError:
                    pass
        print(f"relocations to {target:#x}: {len(hits)}", flush=True)
        if hits != expected:
            print(f"  MISMATCH vs recorded relocations: {expected}", flush=True)
            ok = False
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
