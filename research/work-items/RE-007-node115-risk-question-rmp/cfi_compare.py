"""Compare built and target CFI rows printed by cfi.sh (read from stdin), offsets relative to each FDE start.

FDEs of one size are compared as a multiset (two windows may share a size).
"""
import re
import sys

text = sys.stdin.read()
built, target = text.split("built FDE rows")[1].split("target FDE rows")


def fdes(block):
    out = {}
    for fde in re.split(r"\n(?=[0-9a-f]{8} [0-9a-f]{16} [0-9a-f]{8} FDE)", block):
        m = re.search(r"pc=([0-9a-f]+)\.\.([0-9a-f]+)", fde)
        if not m:
            continue
        base = int(m.group(1), 16)
        rows = [(int(l.split()[0], 16) - base, tuple(l.split()[1:]))
                for l in fde.splitlines() if re.match(r"^[0-9a-f]{16} ", l)]
        out.setdefault(int(m.group(2), 16) - base, []).append(tuple(rows))
    return out


b, t = fdes(built), fdes(target)
for size, groups in sorted(b.items()):
    rows = groups[0]
    equal = sorted(groups) == sorted(t.get(size, []))
    print(f"FDE size {size:#x}: {len(groups)} FDE(s), {len(rows)} rows, equal to target: {equal}")
