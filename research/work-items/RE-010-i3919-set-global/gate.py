"""The gate before the repetition of an old price update in begin_block 0x54a9c70 of node #115.

  python3 -B gate.py          # compare with the vectors, then the controls
  python3 -B gate.py --save   # rewrite the vectors

tools/x86_115.py interprets 0x54b0cca..0x54b0d4e. Nothing of the target is executed.
"""
import itertools
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

VECTORS = ROOT / "src/exchange/tests/data/refresh_gate_115.tsv"
ENTRY, OPEN, CLOSED = 0x54B0CCA, 0x54B0D4E, 0x54B15A2
RBX, STATE_SLOT = 3, 0x18
TAG, NOW, HEIGHT, INITIAL, UNTIL, UNTIL_HEIGHT = 0x4478, 0x60, 0x28, 0x10, 0x4E04, 0x4D98
DAY, TOP = 0xFD0026, 2**64 - 1
CONTROLS = [
    (0x54B0CEC + 1, 0x9C, 0x9D, "a time on an earlier day is before"),
    (0x54B0D08, 0x73, 0x77, "the exact time is reached"),
    (0x54B0D1C, 0x73, 0x77, "the exact height is reached"),
    (0x54B0D48 + 1, 0x82, 0x86, "5,000 blocks after the first height are enough"),
    (0x54B0D2A + 3, 0x78, 0x79, "it is 5,000 blocks"),
    (0x54B0D41 + 2, 0x43, 0x42, "the sum stops at the largest number"),
]


def cases():
    now = (DAY, 100, 500)
    times = [now, (DAY, 100, 499), (DAY, 100, 501), (DAY, 99, 900), (DAY, 101, 0), (DAY - 16, 86399, 0), (DAY + 16, 0, 0),
             (0xF6401A, 5, 5), (DAY, 0, 0)]
    heights = [(h, u, i) for i in (0, 7, TOP - 4999, TOP) for h in (0, 5006, 5007, TOP) for u in (0, h, min(h + 1, TOP), TOP)]
    rows = [(now, until, *row) for until, row in itertools.product(times, heights)]
    return list(dict.fromkeys(rows))


def run(image, case, patches=None, tag=1):
    """`open` or `closed`, by the branch that the instructions take."""
    now, until, height, until_height, initial = case
    m = x.Machine(image, patches)
    state, frame = x.HEAP_BASE + 0x1000, x.STACK_TOP - 0x4000
    for at, words in ((NOW, now), (UNTIL, until)):
        for i, word in enumerate(words):
            m.memory.write(state + at + 4 * i, 4, word)
    for at, word in ((HEIGHT, height), (INITIAL, initial), (UNTIL_HEIGHT, until_height)):
        m.memory.write(state + at, 8, word)
    m.memory.write(state + TAG, 4, tag)
    m.memory.write(state + TAG + 8, 8, x.to_bits(10.0))
    m.memory.write(frame + STATE_SLOT, 8, state)
    m.regs[RBX], m.regs[x.RSP] = state, frame
    pc = ENTRY
    for _ in range(64):
        if pc in (OPEN, CLOSED):
            return "open" if pc == OPEN else "closed"
        pc = m.step(x.decode(m.read_code, pc))
    raise SystemExit("the gate did not end")


def main():
    image = x.load_image()
    clock = lambda t: "/".join(map(str, t))
    rows = [(case, run(image, case)) for case in cases()]
    if any(run(image, case, tag=0) != "closed" for case in cases()):
        raise SystemExit("without an age limit the gate is closed")
    lines = ["# now, post_only_until_time, height, post_only_until_height, initial_height, observed"]
    lines += ["\t".join([clock(n), clock(u), str(h), str(uh), str(i), out]) for (n, u, h, uh, i), out in rows]
    text = "\n".join(lines) + "\n"
    if "--save" in sys.argv:
        VECTORS.write_text(text)
    if VECTORS.read_text() != text:
        raise SystemExit("the vectors differ")
    print(f"{len(rows)} states, {sum(out == 'open' for _, out in rows)} open")
    for va, old, new, what in CONTROLS:
        if image.blob[image.offset(va)] != old:
            raise SystemExit(f"{va:#x} is not {old:#x}")
        changed = sum(run(image, case, {va: new}) != out for case, out in rows)
        print(f"{va:#x} {old:#04x} -> {new:#04x}: {changed} states change ({what})")
        if not changed:
            raise SystemExit("a control changes nothing")


main()
