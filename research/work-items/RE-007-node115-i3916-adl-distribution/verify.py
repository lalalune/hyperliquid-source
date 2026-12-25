#!/usr/bin/env python3
"""Interpret node #115's 0x446c200 with 0x4479590 on every case and compare with vectors.txt (see README.md).

    python3 verify.py             check vectors.txt, extents and reach
    python3 verify.py --controls  also invert every reached branch of the distributor and the credit
    python3 verify.py --write     choose the drawn cases again and write vectors.txt (slow)
"""
import collections
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import joined  # noqa: E402
from adl import DISTRIBUTE, ENTRY, x  # noqa: E402

DRAWN = 2400
EXTENTS = {ENTRY: 24065, DISTRIBUTE: 1166, joined.CREDIT: None}
SLOT = 0x64E7918


def check(ok, text):
    print(("ok   " if ok else "FAIL ") + text)
    if not ok:
        raise SystemExit(1)


def main():
    image = x.load_image()
    check(True, "SHA-256 " + x.SHA256)
    for start, size in EXTENTS.items():
        low, high = image.exact_fde(start)
        check(size in (None, high - low), "FDE %#x..%#x (%d B)" % (low, high, high - low))
    check(image.relative()[SLOT] == DISTRIBUTE, "slot %#x holds %#x" % (SLOT, DISTRIBUTE))

    machine, path = joined.Joined(image), HERE / "vectors.txt"
    if "--write" in sys.argv:
        # Keep the draws that reach the distributor.
        names = []
        for seed in range(DRAWN):
            result = machine.probe(joined.drawn(seed))
            if result.get("payments") or result.get("panic", "").startswith("library/core"):
                names.append("drawn %d" % seed)
    else:
        names = [line.split("|")[0] for line in path.read_text().splitlines()]
    todo = joined.every(names)
    lines, first_use, steps, totals = {}, {}, {}, collections.Counter()
    for name, c in todo.items():
        before = machine.steps
        result = machine.probe(c)
        steps[name] = machine.steps - before
        for va in machine.seen:
            first_use.setdefault(va, name)
        lines[name] = joined.result_line(result)
        totals.update({"panics": "panic" in result, "distributions": len(result.get("collected", ())),
                       "payments": len(result.get("payments", ())), "named DEX": c["dex"] != 0})
    text = "".join("%s|%s|%s\n" % (name, joined.case_line(c), lines[name]) for name, c in todo.items())
    if "--write" in sys.argv:
        path.write_text(text)
    check(path.read_text() == text, "%d calls equal vectors.txt: %s" % (len(todo), dict(sorted(totals.items()))))

    order = list(todo)
    for start in (DISTRIBUTE, joined.CREDIT):
        rows = x.decode_range(image, *image.exact_fde(start))
        print("%#x: %d of %d instructions reached" % (start, sum(r.va in first_use for r in rows), len(rows)))
        if "--controls" not in sys.argv:
            continue

        def effect(machine, names):
            for name in names:
                machine.step_limit = 4 * steps[name] + 10_000
                try:
                    if joined.result_line(machine.probe(todo[name])) != lines[name]:
                        return "another result"
                except Exception:  # a mutant may leave the modelled memory or never end
                    return "stopped"
            return "none"

        check(effect(joined.Joined(image), order) == "none", "null control: unmodified bytes, no effect")
        found, silent = collections.Counter(), []
        for row in rows:
            if row.op != "jcc" or row.va not in first_use:
                continue
            at = row.va + (1 if row.data[0] == 0x0F else 0)
            mutant = joined.Joined(image, {at: image.blob[image.offset(at)] ^ 1})
            how = effect(mutant, [first_use[row.va]] + order)
            found[how] += 1
            if how == "none":
                silent.append(hex(row.va))
        print("  inverted branches: %s, without effect %s" % (dict(sorted(found.items())), silent))


if __name__ == "__main__":
    main()
