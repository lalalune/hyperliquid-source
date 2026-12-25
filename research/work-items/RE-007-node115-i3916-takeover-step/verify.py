#!/usr/bin/env python3
"""Interpret node #115's 0x2c300a0 on every case and compare with vectors.txt (see README.md).

    python3 verify.py            check vectors.txt, extents and references
    python3 verify.py --write    write vectors.txt from the target's bytes
    python3 verify.py --twins    also run the two other copies on every case
    python3 verify.py --controls also invert every conditional branch of 0x2c300a0 that the cases reach
"""
import collections
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import step_cases as cases  # noqa: E402
from trading import ENTRY, Step, x  # noqa: E402

DRAWN = 300
EXTENTS = {ENTRY: 6254, 0x5570660: 6159, 0x5571E70: 6154, 0x22F6090: 726, 0x4201850: 343, 0x42051D0: 410}
# The other copies: their cancel, drain, fill and ledger callees, and what is added to the exchange offsets from +0x7c8 on.
TWINS = {0x5571E70: ((0x58F43E0, 0x593A7A0, 0x5B02270, 0x3FBB2A0), 0),
         0x5570660: ((0x58F49A0, 0x593B2F0, 0x5B02270, 0x51FB310), 0xB70)}
CALLS = ((0x262AE09, ENTRY), (0x2BF7276, ENTRY), (0x54D9C3A, 0x5571E70), (0x523E901, 0x5571E70),
         (0x54D3F7A, 0x5570660), (0x523D8A1, 0x5570660))


def check(ok, text):
    print(("ok   " if ok else "FAIL ") + text)
    if not ok:
        raise SystemExit(1)


def run(machine, todo):
    lines = []
    for name, c in todo.items():
        lines.append("%s|%s|%s" % (name, cases.case_line(c), cases.result_line(machine.probe(c))))
    return lines


def main():
    image = x.load_image()
    check(True, "SHA-256 " + x.SHA256)
    for start, size in EXTENTS.items():
        low, high = image.exact_fde(start)
        check(high - low == size, "FDE %#x..%#x (%d B)" % (low, high, high - low))
    for at, target in CALLS:
        blob = image.blob[image.offset(at):image.offset(at) + 5]
        check(blob[0] == 0xE8 and at + 5 + int.from_bytes(blob[1:], "little", signed=True) == target,
              "call %#x -> %#x, in the function %#x..%#x" % (at, target, *image.fde(at)))

    todo = cases.every(DRAWN)
    machine = Step(image)
    lines, reached, kinds, first_use, steps = [], set(), collections.Counter(), {}, {}
    for name, c in todo.items():
        before = machine.steps
        line = cases.result_line(machine.probe(c))
        steps[name] = machine.steps - before
        for va in machine.seen - reached:
            first_use[va] = name
        reached |= machine.seen
        kinds[next((k for k in ("panic", "not-below", "isolated", "underwater") if k in line.split()[:3]), "taken over")] += 1
        lines.append("%s|%s|%s" % (name, cases.case_line(c), line))
    path = HERE / "vectors.txt"
    if "--write" in sys.argv:
        path.write_text("\n".join(lines) + "\n")
    check(path.read_text().splitlines() == lines, "%d calls equal vectors.txt: %s" % (len(lines), dict(sorted(kinds.items()))))
    if "--twins" in sys.argv:
        for entry, (callees, shift) in TWINS.items():
            check(run(Step(image, None, entry, callees, shift), todo) == lines, "%#x gives the same %d results" % (entry, len(lines)))
    rows = x.decode_range(image, *image.exact_fde(ENTRY))
    print("%#x: %d of %d instructions reached" % (ENTRY, sum(r.va in reached for r in rows), len(rows)))
    if "--controls" not in sys.argv:
        return
    expected = {line.split("|")[0]: line.split("|")[2] for line in lines}
    # The same procedure on unmodified bytes must find nothing, or the counts below mean nothing.
    check(effect(Step(image), list(todo), todo, expected, steps) == "none", "null control: unmodified bytes, no effect")
    branches = [r for r in rows if r.op == "jcc" and r.va in reached]
    found, silent = collections.Counter(), []
    for row in branches:
        # Invert the condition: the low bit of the opcode (0x7x, or 0x8x after 0x0f).
        at = row.va + (1 if row.data[0] == 0x0F else 0)
        mutant = Step(image, {at: image.blob[image.offset(at)] ^ 1})
        how = effect(mutant, sample(first_use[row.va], todo), todo, expected, steps)
        found[how] += 1
        if how == "none":
            silent.append(hex(row.va))
    print("  inverted branches: %d, %s, without effect %s" % (len(branches), dict(sorted(found.items())), silent), flush=True)


def sample(first, todo):
    """The case that first reached the branch, a spread of the others, then all of them."""
    names = list(todo)
    return [first] + names[:100:4] + names[100::25] + names


def effect(machine, names, todo, expected, steps):
    """How the first case that notices the change notices it: another result, a stop, or not at all."""
    for name in names:
        machine.step_limit = 4 * steps[name] + 10_000
        try:
            if cases.result_line(machine.probe(todo[name])) != expected[name]:
                return "another result"
        except Exception:  # a mutant may leave the modelled memory or never end
            return "stopped"
    return "none"


if __name__ == "__main__":
    main()
