#!/usr/bin/env python3
"""Interpret node #115's 0x446c200 on every case and compare with vectors.txt (see README.md).

    python3 verify.py            check vectors.txt, extents and reach
    python3 verify.py --write    write vectors.txt from the target's bytes
    python3 verify.py --controls also invert every reached branch of the function (slow)
"""
import collections
import multiprocessing
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import adl_cases as cases  # noqa: E402
from adl import DISTRIBUTE, ENTRY, Adl, x  # noqa: E402

DRAWN = 300
EXTENTS = {ENTRY: 24065, 0x457C920: None, 0x3EC0CF0: None, 0x3C6D620: 389, 0x446B840: 1008, 0x4472010: 2946, 0x42020F0: 869,
           0x4204B80: None, 0x3BEB700: 626, 0x3BEB980: 994}
SLOT = 0x64E79D8
STRINGS = {0x43F3AB: b"self.adl_shortfall_remaining", 0x7D2414: b"Auto-deleveragings triggered",
           0x7D2430: b"Not performing auto-deleveraging because shortfall is acceptable"}


def check(ok, text):
    print(("ok   " if ok else "FAIL ") + text)
    if not ok:
        raise SystemExit(1)


def forked(function, items, workers=3):
    """`map` in a few forked processes; the closure is inherited, not pickled."""
    global job
    job = lambda i: function(items[i])  # noqa: E731
    with multiprocessing.get_context("fork").Pool(workers) as pool:
        return pool.map(run_job, range(len(items)), chunksize=4)


def run_job(i):
    return job(i)


def main():
    image = x.load_image()
    check(True, "SHA-256 " + x.SHA256)
    for start, size in EXTENTS.items():
        low, high = image.exact_fde(start)
        check(size in (None, high - low), "FDE %#x..%#x (%d B)" % (low, high, high - low))
    check(image.relative()[SLOT] == ENTRY, "slot %#x holds %#x" % (SLOT, ENTRY))
    for at, text in STRINGS.items():
        offset = image.offset(at)
        check(text in image.blob[offset:offset + 160], "%#x: %s" % (at, text.decode()))

    todo = cases.every(DRAWN)
    machine = Adl(image)
    lines, reached, kinds, first_use, steps = [], set(), collections.Counter(), {}, {}
    for name, c in todo.items():
        before = machine.steps
        result = machine.probe(c)
        steps[name] = machine.steps - before
        for va in machine.seen - reached:
            first_use.setdefault(va, name)
        reached |= machine.seen
        kinds["panic" if "panic" in result else "%d rounds" % result["rounds"]] += 1
        kinds["trades"] += len(result.get("trades", ()))
        kinds["cases with a surplus"] += bool(result.get("collected"))
        lines.append("%s|%s|%s\n" % (name, cases.case_line(c), cases.result_line(result)))
    path = HERE / "vectors.txt"
    if "--write" in sys.argv:
        path.write_text("".join(lines))
    check(path.read_text() == "".join(lines), "%d calls equal vectors.txt: %s" % (len(lines), dict(sorted(kinds.items()))))
    print("functions of the target interpreted: %d (the distributor %#x is recorded, not run)" % (
        len({image.fde(va) for va in reached}), DISTRIBUTE))
    rows = x.decode_range(image, *image.exact_fde(ENTRY))
    print("%#x: %d of %d instructions reached" % (ENTRY, sum(r.va in reached for r in rows), len(rows)))
    if "--controls" not in sys.argv:
        return

    expected = {line.split("|")[0]: line.split("|")[2].rstrip("\n") for line in lines}
    names = list(todo)

    def effect(machine, order):
        """How the first case that notices the change notices it: another result, a stop, or not at all."""
        for name in order:
            machine.step_limit = 4 * steps[name] + 10_000
            try:
                if cases.result_line(machine.probe(todo[name])) != expected[name]:
                    return "another result"
            except Exception:  # a mutant may leave the modelled memory or never end
                return "stopped"
        return "none"

    # The same procedure on unmodified bytes must find nothing, or the counts below mean nothing.
    check(effect(Adl(image), names) == "none", "null control: unmodified bytes, no effect")
    branches = [r for r in rows if r.op == "jcc" and r.va in reached]

    def control(row):
        # Invert the condition: the low bit of the opcode (0x7x, or 0x8x after 0x0f).
        at = row.va + (1 if row.data[0] == 0x0F else 0)
        mutant = Adl(image, {at: image.blob[image.offset(at)] ^ 1})
        return effect(mutant, [first_use[row.va]] + names[:50:4] + names[50::25] + names)

    outcomes = forked(control, branches)
    found = collections.Counter(outcomes)
    silent = [hex(row.va) for row, how in zip(branches, outcomes) if how == "none"]
    print("  inverted branches: %d, %s, without effect %s" % (len(branches), dict(sorted(found.items())), silent))


if __name__ == "__main__":
    main()
