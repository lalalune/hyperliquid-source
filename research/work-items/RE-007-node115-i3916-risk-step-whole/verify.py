#!/usr/bin/env python3
"""Interpret node #115's whole risk step 0x2bf2ed0 on every case and compare with vectors.txt (see README.md).

    python3 verify.py            check vectors.txt and extents
    python3 verify.py --write    write vectors.txt from the target's bytes
    python3 verify.py --controls also invert every conditional branch that the cases reach in the parts
                                 that no earlier packet covers
"""
import collections
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from whole import ENTRY, SALE, Whole, x  # noqa: E402  (it also finds the earlier packets)
import whole_cases as cases  # noqa: E402

PRICE = 0x294E1D0
EXTENTS = {ENTRY: 23556, SALE: None, PRICE: None}
# Between the parts of the earlier packets, and after them.
NEW = ((ENTRY, 0x2BF33A5), (0x2BF3FAC, 0x2BF58F1), (0x2BF73E0, None))
VECTORS = HERE / "vectors.txt"


def check(ok, text):
    print(("ok   " if ok else "FAIL ") + text, flush=True)
    if not ok:
        raise SystemExit(1)


def line(name, c, machine):
    return "%s|%s|%s" % (name, cases.case_line(c), cases.result_line(c, machine.probe(c)))


def effect(machine, names, todo, expected, steps):
    """How the first case that notices the change notices it: another result, a stop, or not at all."""
    for name in names:
        machine.step_limit = machine.steps + 4 * steps[name] + 10_000
        try:
            if line(name, todo[name], machine) != expected[name]:
                return "another result"
        except Exception:  # a mutant may leave the modelled memory, call in another order or never end
            return "stopped"
    return "none"


def controls(image, rows, todo, expected, steps, first_use):
    names = list(todo)
    check(effect(Whole(image), names, todo, expected, steps) == "none", "null control: unmodified bytes, no effect")
    found, silent = collections.Counter(), []
    for row in rows:
        if row.op != "jcc" or row.va not in first_use:
            continue
        # Invert the condition: the low bit of the opcode (0x7x, or 0x8x after 0x0f).
        at = row.va + (1 if row.data[0] == 0x0F else 0)
        mutant = Whole(image, {at: image.blob[image.offset(at)] ^ 1})
        how = effect(mutant, [first_use[row.va]] + names[::7] + names, todo, expected, steps)
        found[how] += 1
        if how == "none":
            silent.append(hex(row.va))
    print("  inverted branches: %s, without effect %s" % (dict(sorted(found.items())), silent), flush=True)


def main():
    image = x.load_image()
    check(True, "SHA-256 " + x.SHA256)
    for start, size in EXTENTS.items():
        low, high = image.exact_fde(start)
        check(low == start and size in (None, high - low), "FDE %#x..%#x (%d B)" % (low, high, high - low))
    todo = cases.every(300)
    machine = Whole(image)
    expected, first_use, steps, kinds = {}, {}, {}, collections.Counter()
    for name, c in todo.items():
        before = machine.steps
        machine.step_limit = before + 5_000_000
        expected[name] = line(name, c, machine)
        steps[name] = machine.steps - before
        for va in machine.seen:
            first_use.setdefault(va, name)
        result = expected[name].split("|")[2].split()
        if result[0] in ("early", "panic"):
            kinds[result[0]] += 1
            continue
        kinds["returned"] += 1
        parts = {"fill": "deleveraged", "order": "with market orders", "taken": "with positions taken over", "sale": "with sales"}
        reached = [text for word, text in parts.items() if word in result]
        kinds.update(reached)
        kinds["all four"] += len(reached) == 4
    if "--write" in sys.argv:
        VECTORS.write_text("\n".join(expected.values()) + "\n", encoding="utf-8")
    check(VECTORS.read_text(encoding="utf-8").splitlines() == list(expected.values()), "%d calls equal vectors.txt: %s" % (len(todo), dict(sorted(kinds.items()))))
    low, high = image.exact_fde(ENTRY)
    whole = x.decode_range(image, low, high)
    print("%#x: %d of %d instructions reached" % (ENTRY, sum(r.va in first_use for r in whole), len(whole)), flush=True)
    parts = [("%#x..%#x" % (a, b or high), [r for r in whole if a <= r.va < (b or high)]) for a, b in NEW]
    parts += [("%#x" % va, x.decode_range(image, *image.exact_fde(va))) for va in (SALE, PRICE)]
    for text, rows in parts:
        print("%s: %d of %d instructions reached" % (text, sum(r.va in first_use for r in rows), len(rows)), flush=True)
        if "--controls" in sys.argv:
            controls(image, rows, todo, expected, steps, first_use)


if __name__ == "__main__":
    main()
