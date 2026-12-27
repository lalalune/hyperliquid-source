#!/usr/bin/env python3
"""Run the scenarios on the bytes of node #115 and compare the lines with vectors.tsv.

    python3 -B verify.py          compare, then change one byte of the target at a time
    python3 -B verify.py --save   write vectors.tsv

The target is read as data (tools/x86_115.py) and never executed."""
import collections
import pathlib
import sys

import rig
import scenarios

HERE = pathlib.Path(__file__).resolve().parent
VECTORS = HERE / "vectors.tsv"
require = rig.require

# (address, old byte, new byte, scenario, what the byte decides)
CONTROLS = [
    (0x2C202E9, 0x85, 0x84, "frozen", "a frozen token of the pair rejects the action"),
    (0x2895082, 0x85, 0x84, "row-checks", "a bad price is reported before a bad size"),
    (0x2D40C5C, 0x84, 0x85, "post-only-period", "an action without rows is 0x6e"),
    (0x2C6B59B, 0x84, 0x85, "closed-pair", "a pair against token 0 needs a row at +0x3fc8"),
    (0x2C6B574, 0x74, 0x75, "closed-pair", "whether the pair has that row"),
    (0x2BB33CB, 0x85, 0x84, "short-quote", "the switch at +0xa72 is off, so a short balance cancels no other order"),
    (0x3C0C958, 0x84, 0x85, "deployer-share", "a fill is settled"),
    (0x3C167F1, 0x74, 0x75, "staked", "the fee of a taker with a discount"),
    (0x3D4EA80, 0x74, 0x75, "deployer-share", "the part of the fee for the deployer of the token"),
    (0x3C1065E, 0x85, 0x84, "referred", "what a fill adds to a fee cell"),
    (0x23F0F7D, 0x75, 0x74, "sweep", "an IOC order that traded gets no reason 8"),
]


def main():
    image, got = rig.load()
    print("target", rig.base.TARGET_SHA256)
    found, steps, lines = {}, 0, []
    for scenario in scenarios.scenarios():
        out, world = rig.run(image, got, scenario)
        require(scenario[0] not in found, "a repeated name")
        found[scenario[0]] = (scenario, out)
        steps += world.steps
        lines += out
    text = "\n".join(lines) + "\n"
    if "--save" in sys.argv[1:]:
        VECTORS.write_text(text)
    require(VECTORS.read_text() == text, "vectors.tsv differs from the target")
    kinds, replies = collections.Counter(), collections.Counter()
    for op, reply in zip(lines, lines[1:]):
        if op.startswith("> "):
            kinds[op.split()[1]] += 1
            replies.update(" ".join(r.split()[:2]) if r.startswith("error") else r.split()[0]
                           for r in reply.split("; ") if op.startswith("> order"))
    print("scenarios %d, operations %d, instructions %d" % (len(found), sum(kinds.values()), steps))
    print("operations:", ", ".join("%s %d" % v for v in sorted(kinds.items())))
    print("rows of orders:", ", ".join("%s %d" % v for v in sorted(replies.items())))
    for at, old, new, name, what in CONTROLS:
        scenario, expected = found[name]
        require(image.blob[image.offset(at)] == old, "the byte at %#x" % at)
        out, _ = rig.run(image, got, scenario, {at: new})
        changed = next(i for i, (a, b) in enumerate(zip(expected, out)) if a != b)
        op = max(i for i in range(changed + 1) if expected[i].startswith("> "))
        print("control %#x %02x->%02x (%s): %s, line %s" % (at, old, new, what, name, expected[op]))
    print("OK")


if __name__ == "__main__":
    main()
