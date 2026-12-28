#!/usr/bin/env python3
"""Interpret the market liquidations of node #115's 0x2bf2ed0 on every case and compare with vectors.txt (see README.md).

    python3 verify.py            check vectors.txt and extents
    python3 verify.py --write    write vectors.txt from the target's bytes
    python3 verify.py --twins    also run the two copies on every case
    python3 verify.py --controls also invert every conditional branch that the cases reach
"""
import collections
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from market import COPIES, MAIN, Market, x  # noqa: E402  (it also finds the earlier packets)
import market_cases as cases  # noqa: E402

EXTENTS = {MAIN.risk.entry: 23556, MAIN.order: 2283, 0x4479A20: 617, 0x3BEB980: None, 0x447EBF0: 500, COPIES[0].risk.entry: 23748,
           COPIES[1].risk.entry: 23828, COPIES[0].order: 2152, COPIES[1].order: 2152}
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
    check(effect(Market(image), names, todo, expected, steps) == "none", "null control: unmodified bytes, no effect")
    found, silent = collections.Counter(), []
    for row in rows:
        if row.op != "jcc" or row.va not in first_use:
            continue
        # Invert the condition: the low bit of the opcode (0x7x, or 0x8x after 0x0f).
        at = row.va + (1 if row.data[0] == 0x0F else 0)
        mutant = Market(image, {at: image.blob[image.offset(at)] ^ 1})
        how = effect(mutant, [first_use[row.va]] + names[:240:3] + names[240::20] + names, todo, expected, steps)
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
    machine = Market(image)
    expected, first_use, steps, kinds = {}, {}, {}, collections.Counter()
    for name, c in todo.items():
        before = machine.steps
        machine.step_limit = before + 5_000_000
        expected[name] = line(name, c, machine)
        steps[name] = machine.steps - before
        for va in machine.seen:
            first_use.setdefault(va, name)
        words = expected[name].split("|")[2].split()
        kinds["panic" if words[0] == "panic" else "with orders" if words[1] != "0" else "without orders"] += 1
    if "--write" in sys.argv:
        VECTORS.write_text("\n".join(expected.values()) + "\n", encoding="utf-8")
    check(VECTORS.read_text(encoding="utf-8").splitlines() == list(expected.values()), "%d calls equal vectors.txt: %s" % (len(todo), dict(sorted(kinds.items()))))
    if "--twins" in sys.argv:
        for copy in COPIES:
            twin = Market(image, None, copy)
            same = []
            for name, c in todo.items():
                twin.step_limit = twin.steps + 5_000_000
                same.append(line(name, c, twin) == expected[name])
            check(all(same), "%#x gives the same %d results" % (copy.risk.entry, len(same)))
    whole = x.decode_range(image, *image.exact_fde(MAIN.risk.entry))
    for text, rows in (("%#x..%#x" % (MAIN.begin, MAIN.end), [r for r in whole if MAIN.begin <= r.va < MAIN.end]),
                       ("%#x" % MAIN.order, x.decode_range(image, *image.exact_fde(MAIN.order)))):
        print("%s: %d of %d instructions reached" % (text, sum(r.va in first_use for r in rows), len(rows)), flush=True)
        if "--controls" in sys.argv:
            controls(image, rows, todo, expected, steps, first_use)


if __name__ == "__main__":
    main()
