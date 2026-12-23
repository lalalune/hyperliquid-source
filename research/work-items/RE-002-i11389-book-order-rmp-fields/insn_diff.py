"""Instruction-level comparison of one #115 extent with one symbol of a built binary (objdump, Intel syntax).

Usage: insn_diff.py START END BINARY SYMBOL_SUBSTRING [LINES]
SYMBOL_SUBSTRING may instead be @ADDR+SIZE (hex, as nm -S prints them) for local symbols that share a name.
Branch and call destinations are written relative to each function (T+n) or as EXT, and rip
displacements as D, so only instruction differences remain. Static only; nothing is executed.
"""
import difflib
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TARGET = ROOT / "artifacts/node/115/hl-node"


def dis(path, start, end):
    out = subprocess.run(["objdump", "-d", "--no-show-raw-insn", "-M", "intel", "--start-address=%#x" % start,
                          "--stop-address=%#x" % end, str(path)], capture_output=True, text=True).stdout
    rows = []
    for line in out.splitlines():
        m = re.match(r"\s+([0-9a-f]+):\s+(.*)", line)
        if not m:
            continue
        ins = re.sub(r"#.*", "", re.sub(r"<[^>]*>", "", m.group(2))).strip()
        ins = re.sub(r"\b[0-9a-f]{5,}\b", lambda x: "T%+d" % (int(x.group(0), 16) - start)
                     if start <= int(x.group(0), 16) < end else "EXT", ins)
        rows.append(re.sub(r"rip\+0x[0-9a-f]+", "rip+D", ins))
    return rows


def symbol(path, needle):
    if needle.startswith("@"):
        addr, size = needle[1:].split("+")
        out = subprocess.run(["nm", "-S", str(path)], capture_output=True, text=True).stdout
        names = [p[3] for p in (line.split() for line in out.splitlines())
                 if len(p) == 4 and int(p[0], 16) == int(addr, 16)]
        return int(addr, 16), int(addr, 16) + int(size, 16), names[0] if names else needle
    out = subprocess.run(["nm", "-S", str(path)], capture_output=True, text=True).stdout
    for line in out.splitlines():
        p = line.split()
        if len(p) == 4 and needle in p[3]:
            return int(p[0], 16), int(p[0], 16) + int(p[1], 16), p[3]
    raise SystemExit("symbol not found: " + needle)


def main():
    start, end, binary, needle = int(sys.argv[1], 16), int(sys.argv[2], 16), sys.argv[3], sys.argv[4]
    lines = int(sys.argv[5]) if len(sys.argv) > 5 else 40
    a = dis(TARGET, start, end)
    s, e, name = symbol(binary, needle)
    b = dis(binary, s, e)
    print("%s: target %d B, built %d B" % (re.split(r"17h[0-9a-f]{16}E", name)[0], end - start, e - s))
    print("\n".join(list(difflib.unified_diff(a, b, lineterm="", n=0))[2:2 + lines]))
    same = sum(1 for x, y in zip(a, b) if x == y)
    print("instructions: target %d, built %d, equal in place %d" % (len(a), len(b), same))


if __name__ == "__main__":
    main()
