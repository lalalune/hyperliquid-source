"""Prints observations.txt: the database calls of the commit 0x38c3240 in the own cases, the check of commits.txt and the
controls. `--write` replaces commits.txt. About nine minutes on one core."""
import collections
import sys
from pathlib import Path

from gen import every, own, text
from x86_115 import SHA256, Halt, load_image

image = load_image()
print("target", SHA256)
print("\nown cases: database calls of the commit, per transaction (in the order of #115), then the elements of the three hashes")
lines, made, kinds = {}, [], collections.Counter()
names = [c["name"] for c in own()]
for c in every():
    rows, n = text(c, image)
    made += rows
    kinds["cases"] += 1
    kinds["hash triples"] += len(n.seen)
    for step in n.steps:
        kinds["transactions"] += 1
        for x in step:
            w = x.split()
            kinds[w[0] if w[0] == "scan" else "erase rows" if w[-1] == "rows" else " ".join(w[:2])] += 1
    if c["name"] in names:
        lines[c["name"]] = rows
        print("  " + c["name"])
        for step, seen in zip(n.steps, n.seen[1:]):
            print("    %s\n      -> %s" % ("; ".join(" ".join(w if len(w) < 16 else w[:4] + ".." + w[-2:] for w in x.split())
                                                   for x in step), " ".join(str(h[0]) for h in seen)))
path = Path(__file__).resolve().parent / "commits.txt"
made = "\n".join(made) + "\n"
if "--write" in sys.argv:
    path.write_text(made)
print("\ncommits.txt %s: %s" % ("equal" if path.read_text() == made else "DIFFERS",
                                ", ".join("%d %s" % (v, k) for k, v in sorted(kinds.items()))))

print("\ncontrols: one byte of the target changed, the named case must change")
by = {c["name"]: c for c in own()}
for va, old, new, name, what in (
        (0x38C2D42, 0x14, 0x13, "emptied-with-slots", "length of the prefix whose slots go"),
        (0x38C2CEC, 0xFF, 0xFE, "emptied-with-slots", "the test for an empty account"),
        (0x3C27EB9, 0x04, 0x03, "emptied-with-slots", "lanes taken out for a deleted slot"),
        (0x3C29105, 0xCD, 0xC9, "funded-with-slots", "byte order of the nonce in the account element"),
        (0x3C293D2, 0x14, 0x15, "slots", "place of the slot in the storage element")):
    assert image.blob[image.offset(va)] == old, (hex(va), hex(image.blob[image.offset(va)]))
    try:
        state = "NOT DETECTED" if text(by[name], image, patches={va: new})[0] == lines[name] else "detected"
    except Halt as e:
        state = "detected (%s)" % str(e)[:60]
    print("  %#x %s, %s: %s" % (va, what, name, state))
