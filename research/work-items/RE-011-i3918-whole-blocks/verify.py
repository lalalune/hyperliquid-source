"""Prints observations.txt: what #115 built for the written chains, the check of chains.txt and the controls. `--write`
replaces chains.txt. About three minutes on one core."""
import collections
import sys
from pathlib import Path

from gen import text  # first: builder.py puts another packet with a gen.py on the path
import chains as S
from x86_115 import SHA256, Halt, load_image

DRAWN = 60
image = load_image()
print("target", SHA256)

written, lines, made, kinds = {c[0]: c for c in S.written()}, {}, [], collections.Counter()
for c in [*written.values(), *S.drawn(DRAWN)]:
    lines[c[0]] = text(*c, image)[0]
    made += lines[c[0]]
    kinds["chains"] += 1
    for x in lines[c[0]]:
        key = x.split()[0]
        if key in ("block", "ran", "refused", "deposit", "action"):
            kinds[key + (" " + x.split()[1] if key == "ran" else "")] += 1
path = Path(__file__).resolve().parent / "chains.txt"
made = "\n".join(made) + "\n"
if "--write" in sys.argv:
    path.write_text(made)
print("\nchains.txt %s: %s" % ("equal" if path.read_text() == made else "DIFFERS",
                               ", ".join("%d %s" % (v, k) for k, v in sorted(kinds.items()))))

print("\nwritten chains: lane, block, base fee, gas used, then r(an), x (refused), what is left in the pools")
for name in written:
    print("  " + name)
    row = None
    for x in lines[name] + ["block"]:
        f = x.split()
        if f[0] == "block":
            if row:
                print("    %s %3s %11s %8s  %-12s %s" % (*row[:4], "".join(row[4]) or "-", " ".join(row[5]) or "-"))
            row = ["big  " if f[1] == "1" else "small", f[3], f[4], f[5], [], []] if len(f) > 1 else None
        elif row and f[0] in ("ran", "refused"):
            row[4].append("r" if f[0] == "ran" else "x")
        elif row and f[0] == "left":
            row[5].append("%s:%s:%s" % ("big" if f[1] == "1" else "small", f[2][:2], f[3]))
        elif row and f[0] in ("deposit", "action"):
            row[5].append(f[0] + (" of " + f[3] if f[0] == "deposit" else ""))

print("\ncontrols: one byte of the target changed, the named chain must change")
for va, old, new, name, what in (
        (0x433E59A, 0x00, 0x01, "types", "base fee without a last block of the lane"),
        (0x433E5BB, 8, 9, "base-fee", "base fee denominator"), (0x433E5C5, 2, 3, "base-fee", "base fee elasticity"),
        (0x433E5D7, 0x00, 0x01, "empty", "base fee floor"),
        (0x29A6CBA, 0x45, 0x44, "two-lanes", "pool of the lane"), (0x29A89C9, 0x45, 0x44, "two-lanes", "pool that is pruned"),
        (0x38C020D, 0x84, 0x85, "core-writer", "the sender must be a known user")):
    assert image.blob[image.offset(va)] == old, hex(va)
    try:
        state = "NOT DETECTED" if text(*written[name], image, patches={va: new})[0] == lines[name] else "detected"
    except Halt as e:
        state = "detected (%s)" % str(e)[:60]
    print("  %#x %s, %s: %s" % (va, what, name, state))
