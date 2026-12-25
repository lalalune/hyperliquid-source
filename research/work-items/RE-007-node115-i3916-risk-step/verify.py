#!/usr/bin/env python3
"""Interpret two parts of node #115's 0x2bf2ed0 on every case and compare with the vectors (see README.md).

    python3 verify.py            check vectors.txt, backstop-vectors.txt and extents
    python3 verify.py --write    write both from the target's bytes
    python3 verify.py --twins    also run both parts of the two copies on every case
    python3 verify.py --controls also invert every conditional branch of both parts that the cases reach
"""
import collections
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import backstop  # noqa: E402
import risk_cases  # noqa: E402
from risk import ENTRY, MAIN, TWINS, Risk, x  # noqa: E402

EXTENTS = {0x2C300A0: 6254, ENTRY: 23556, 0x446C200: 24065, 0x4479A20: 617, 0x4479590: 1166}


def check(ok, text):
    print(("ok   " if ok else "FAIL ") + text, flush=True)
    if not ok:
        raise SystemExit(1)


def line(cases, name, c, machine):
    return "%s|%s|%s" % (name, cases.case_line(c), cases.result_line(c, machine.probe(c)))


def effect(cases, machine, names, todo, expected, steps):
    """How the first case that notices the change notices it: another result, a stop, or not at all."""
    for name in names:
        machine.step_limit = 4 * steps[name] + 10_000
        try:
            if line(cases, name, todo[name], machine) != expected[name]:
                return "another result"
        except Exception:  # a mutant may leave the modelled memory, call in another order or never end
            return "stopped"
    return "none"


def part(image, cases, make, count, path, begin, end):
    todo = cases.every(count)
    machine = make(image)
    expected, first_use, steps, kinds = {}, {}, {}, collections.Counter()
    for name, c in todo.items():
        before = machine.steps
        machine.step_limit = 3_000_000
        expected[name] = line(cases, name, c, machine)
        steps[name] = machine.steps - before
        for va in machine.seen:
            first_use.setdefault(va, name)
        words = expected[name].split("|")[2].split()
        fills = "fill" in words or "fills" in words and words[words.index("fills") + 1] != "0"
        kinds[words[0] if words[0] in ("panic", "early") else "with fills" if fills else "without fills"] += 1
    if "--write" in sys.argv:
        path.write_text("\n".join(expected.values()) + "\n")
    check(path.read_text().splitlines() == list(expected.values()), "%d calls equal %s: %s" % (len(todo), path.name, dict(sorted(kinds.items()))))
    if "--twins" in sys.argv:
        for copy in TWINS if cases is risk_cases else backstop.COPIES:
            twin = make(image, None, copy)
            check([line(cases, name, c, twin) for name, c in todo.items()] == list(expected.values()),
                  "%#x gives the same %d results" % (copy.entry if cases is risk_cases else copy.begin, len(todo)))
    rows = [r for r in x.decode_range(image, *image.exact_fde(ENTRY)) if begin <= r.va < end]
    print("%#x..%#x: %d of %d instructions reached" % (begin, end, sum(r.va in first_use for r in rows), len(rows)), flush=True)
    if "--controls" not in sys.argv:
        return
    # The same procedure on unmodified bytes must find nothing, or the counts below mean nothing.
    names = list(todo)
    check(effect(cases, make(image), names, todo, expected, steps) == "none", "null control: unmodified bytes, no effect")
    found, silent = collections.Counter(), []
    for row in rows:
        if row.op != "jcc" or row.va not in first_use:
            continue
        # Invert the condition: the low bit of the opcode (0x7x, or 0x8x after 0x0f).
        at = row.va + (1 if row.data[0] == 0x0F else 0)
        mutant = make(image, {at: image.blob[image.offset(at)] ^ 1})
        how = effect(cases, mutant, [first_use[row.va]] + names[:120:3] + names[120::20] + names, todo, expected, steps)
        found[how] += 1
        if how == "none":
            silent.append(hex(row.va))
    print("  inverted branches: %s, without effect %s" % (dict(sorted(found.items())), silent), flush=True)


def main():
    image = x.load_image()
    check(True, "SHA-256 " + x.SHA256)
    for start, size in EXTENTS.items():
        low, high = image.exact_fde(start)
        check(high - low == size, "FDE %#x..%#x (%d B)" % (low, high, high - low))
    part(image, backstop, backstop.Backstop, 250, HERE / "backstop-vectors.txt", backstop.BEGIN, min(backstop.ENDS))
    part(image, risk_cases, Risk, 300, HERE / "vectors.txt", ENTRY, MAIN.end)


if __name__ == "__main__":
    main()
