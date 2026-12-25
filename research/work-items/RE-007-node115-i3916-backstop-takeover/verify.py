#!/usr/bin/env python3
"""Interpret node #115's 0x4473d10 on every case and compare with vectors.txt (see README.md).

    python3 verify.py            check vectors.txt, extents and reach
    python3 verify.py --write    write vectors.txt from the target's bytes
    python3 verify.py --controls also invert every reached branch of four functions (about 15 minutes)
"""
import collections
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cases  # noqa: E402
from takeover import ENTRY, Takeover, x  # noqa: E402

DRAWN = 300
EXTENTS = {
    ENTRY: 13269, 0x42038E0: None, 0x42044D0: None, 0x3D6CFF0: None, 0x3BEB390: None, 0x3BEB700: None, 0x3BEB980: 994,
    0x3DB8470: None, 0x44DCF80: None, 0x3CC5D00: None, 0x3F198E0: None, 0x3F15740: None, 0x4206F70: None, 0x4201DD0: None,
    0x4205DE0: None, 0x44831A0: None, 0x4483500: None,
}
# rel32 fields of the three references to the GOT slot that holds 0x4473d10.
SLOT, CALLERS = 0x64E7B38, (0x2C30150, 0x5570716, 0x5571F20)
CONTROLLED = (ENTRY, 0x42038E0, 0x42044D0, 0x3D6CFF0)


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
    check(image.relative()[SLOT] == ENTRY, "slot %#x holds %#x" % (SLOT, ENTRY))
    for at in CALLERS:
        rel = int.from_bytes(image.blob[image.offset(at):image.offset(at) + 4], "little", signed=True)
        check(at + 4 + rel == SLOT, "reference at %#x, in the function %#x..%#x" % (at, *image.fde(at)))

    todo = cases.every(DRAWN)
    machine = Takeover(image)
    lines, reached, kinds, first_use, steps = [], set(), collections.Counter(), {}, {}
    for name, c in todo.items():
        before = machine.steps
        line = cases.result_line(machine.probe(c))
        steps[name] = machine.steps - before
        for va in machine.seen - reached:
            first_use.setdefault(va, name)
        reached |= machine.seen
        kinds[line.split()[0]] += 1
        lines.append("%s|%s|%s\n" % (name, cases.case_line(c), line))
    path = HERE / "vectors.txt"
    if "--write" in sys.argv:
        path.write_text("".join(lines))
    check(path.read_text() == "".join(lines), "%d calls equal vectors.txt: %s" % (len(lines), dict(sorted(kinds.items()))))

    expected = {line.split("|")[0]: line.split("|")[2].rstrip("\n") for line in lines}
    if "--controls" in sys.argv:
        # The same procedure on unmodified bytes must find nothing, or the counts below mean nothing.
        check(effect(Takeover(image), list(todo), todo, expected, steps) == "none", "null control: unmodified bytes, no effect")
    print("functions of the target interpreted: %d" % len({image.fde(va) for va in reached}))
    for start in CONTROLLED:
        rows = x.decode_range(image, *image.exact_fde(start))
        print("%#x: %d of %d instructions reached" % (start, sum(r.va in reached for r in rows), len(rows)))
        if "--controls" not in sys.argv:
            continue
        branches = [r for r in rows if r.op == "jcc" and r.va in reached]
        found, silent = collections.Counter(), []
        for row in branches:
            # Invert the condition: the low bit of the opcode (0x7x, or 0x8x after 0x0f).
            at = row.va + (1 if row.data[0] == 0x0F else 0)
            mutant = Takeover(image, {at: image.blob[image.offset(at)] ^ 1})
            how = effect(mutant, sample(first_use[row.va], todo), todo, expected, steps)
            found[how] += 1
            if how == "none":
                silent.append(hex(row.va))
        print("  inverted branches: %d, %s, without effect %s" % (len(branches), dict(sorted(found.items())), silent), flush=True)


def sample(first, todo):
    """The case that first reached the branch, a spread of the others, then all of them."""
    names = list(todo)
    return [first] + names[:60:4] + names[60::25] + names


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
