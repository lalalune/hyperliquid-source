"""Prints observations.txt: what the installer writes, the gas of every kind of call, the check of calls.txt and the
controls. `--write` replaces calls.txt. About five minutes on one core."""
import struct
import sys
from pathlib import Path

from gen import SYSTEM, run  # first: it puts the packet with node.py and x86_115 on the path
from node import Node
from x86_115 import SHA256, load_image

image = load_image()
print("target", SHA256)
made = run(image)
path = Path(__file__).resolve().parent / "calls.txt"
if "--write" in sys.argv:
    path.write_text("\n".join(made) + "\n")
rows = [x.split(" ") for x in made]
calls = [x for x in rows if x[0] not in ("code", "installed")]
print("\ncalls.txt %s: %d calls, %d installations" % (
    "equal" if path.read_text() == "\n".join(made) + "\n" else "DIFFERS", len(calls), sum(x[0] == "installed" for x in rows)))

print("\ninstaller 0x434d2c0: contract, nonce and balance before, after, slots")
for x in rows:
    if x[0] == "installed":
        print("  " + " ".join(x[1:]))

print("\ngas of a direct call without the 21,000 and the calldata; + is the least gas beyond the spent gas that is enough")
seen = {}
for x in calls:
    if x[0].startswith("via-"):
        continue
    data = b"" if x[4] == "-" else bytes.fromhex(x[4])
    if x[0] not in seen:
        base = 21_000 + sum(16 if b else 4 for b in data) + (4_300 if x[0].startswith("warm-") else 0)
        seen[x[0]] = [x[5], int(x[6]) - base, int(x[7]), int(x[6]), 0]
    elif x[5] == seen[x[0]][0]:
        seen[x[0]][4] = int(x[3]) - seen[x[0]][3]
for name, (kind, gas, refund, _, more) in seen.items():
    print("  %-46s %-7s %6d%s%s" % (name.replace("f" * 64, "max"), kind, gas, " +%d" % more if more else "",
                                    " refund %d" % refund if refund else ""))

memory = Node(image, {}, {}).mem
print("\ncontrols: one byte of the embedded code changed, the named call must change")
for contract, pattern, name, what in ((0, "610190", "raw-4", "turns of the loop, 400"),
                                      (2, "6108fc", "via-d1-withdraw-0", "gas for the receiver, 2,300")):
    start, size = struct.unpack("<QQ", memory.bytes_at(SYSTEM[contract][1] + 8, 16))
    code = image.blob[image.offset(start):image.offset(start) + size]
    assert code.count(bytes.fromhex(pattern)) == 1
    at = start + code.index(bytes.fromhex(pattern)) + 2
    was = [x for x in made if x.startswith(name + " ")]
    got = [x for x in run(image, {at: image.blob[image.offset(at)] ^ 1}, {name}) if x.startswith(name + " ")]
    print("  %#x %s, %s: %s" % (at, what, name, "NOT DETECTED" if got == was else "detected"))
