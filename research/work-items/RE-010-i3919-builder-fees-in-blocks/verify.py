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
    (0x5930EDE, 0x85, 0x84, "sub-account", "the owner of a sub-account pays with its own approval"),
    (0x593100D, 0x64, 0x65, "approval", "the largest fee, 100"),
    (0x59310B0, 0x87, 0x83, "approval", "a fee equal to the approved one passes"),
    (0x5935550, 0x05, 0x06, "shares", "at most five shares"),
    (0x59355CD, 0xA0, 0xA1, "shares", "the shares add up to 100,000 at most"),
    (0x3C15F50, 0x5E, 0x59, "rest-and-trade", "the fee is divided by 100,000"),
    (0x3C1B278, 0x29, 0x85, "shares", "a share is taken from what the builder gets"),
    (0x3C1A33D, 0xD9, 0xC9, "rest-and-trade", "the credit that the builder can claim"),
    (0x3C1A389, 0xD9, 0xC9, "rest-and-trade", "what the builder collected in all"),
    (0x555DD45, 0x64, 0x00, "modify", "a change keeps the builder"),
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
