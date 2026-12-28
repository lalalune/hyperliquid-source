#!/usr/bin/env python3
"""Direct-call / tail-jump census and stored-reference census.

Target: the shared-release array teardown routine 0x5d590c0.
Scans the executable LOAD segment of work/hl-node-115.bin for E8 (call)
and E9 (jmp) rel32 sites whose target is the routine, then confirms
each candidate by re-disassembling the site with objdump. The scan
walks E8/E9 byte positions with bytes.find (same candidate set as a
byte-by-byte walk, without the byte-by-byte cost). Also scans
relocation addends and the full file for stored qword references
to the routine, and reports the single-threaded flag slot resolution.
Run from the repository root.

Usage: python3 census.py  (prints the census; exits non-zero on surprise)
"""
import struct
import subprocess
import sys

BIN = "work/hl-node-115.bin"
EXEC = [(0x1418300, 0x1419300, 0x4FD88A0)]
TARGETS = [0x5D590C0]
EXPECTED = {
    0x5D590C0: [(0x5d5d068, "call"), (0x5d93872, "call"),
                (0x5e46060, "call"), (0x5edba2b, "call"),
                (0x5f74cb9, "call"), (0x5f7cf9a, "call")],
}
EXPECTED_RELOCS = {
    0x5D590C0: [],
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
                capture_output=True, text=True, check=True).stdout
            for line in out.splitlines():
                if (f"{va:x}:" in line and f"{target:x}" in line
                        and ("call" in line or "jmp" in line)):
                    confirmed.append((va, "call" if op == 0xE8 else "jmp"))
        print(f"{target:#x}: {len(confirmed)} sites")
        for va, kind in confirmed:
            print(f"  {va:#x} {kind}")
        if confirmed != EXPECTED[target]:
            print(f"  MISMATCH vs recorded census: {EXPECTED[target]}")
            ok = False
        stored = data.count(struct.pack("<Q", target))
        print(f"{target:#x}: {stored} stored qwords (full-file scan)")
        if stored != 0:
            ok = False
    relocs = subprocess.run(["readelf", "-r", BIN],
                            capture_output=True, text=True, check=True).stdout
    for target, expected in EXPECTED_RELOCS.items():
        hits = []
        for ln in relocs.splitlines():
            f = ln.split()
            if len(f) >= 4 and f[2] == "R_X86_64_RELATIVE":
                try:
                    if int(f[-1], 16) == target:
                        hits.append((int(f[0], 16), int(f[-1], 16)))
                except ValueError:
                    pass
        print(f"{target:#x}: {len(hits)} stored references")
        if hits != expected:
            print(f"  MISMATCH vs recorded relocations: {expected}")
            ok = False
    flag_lines = [ln for ln in relocs.splitlines()
                  if ln.startswith("0000064ed290")]
    print("flag slot 0x64ed290 relocations:")
    for ln in flag_lines:
        print(f"  {ln.strip()}")
    if not any("R_X86_64_GLOB_DAT" in ln
               and "__libc_single_threaded" in ln for ln in flag_lines):
        print("  MISMATCH: expected GLOB_DAT __libc_single_threaded line")
        ok = False
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
