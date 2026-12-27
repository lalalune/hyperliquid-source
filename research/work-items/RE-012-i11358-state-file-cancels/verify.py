#!/usr/bin/env python3
"""Interpret node #115 again on `orders.rmp` and compare every row of `steps.tsv`.

The target is read and interpreted by `tools/x86_115.py`; it never runs as a process.
It first places the orders again and compares `orders.rmp` too. Then one byte of the
target is changed at a time: each change must give another table for the steps named.
"""
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[2] / "tools")]
import orders115 as o  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Address of the byte, its value, the new value, the step, and what the byte is.
CONTROLS = [
    (0x5484B5E, 0x36, 0x37, "D noop", "the tag of an account that is not known"),
    (0x5551519, 0x6E, 0x6F, "C cancel 10000:123", "the tag of a frozen token"),
    (0x5573B15, 0xC9, 0xC8, "B cancel 0:999", "the status of an order that is not there"),
    (0x55689DC, 0x50, 0x58, "B cancel 0:999", "the counter of the rows, ctr.tc"),
    (0x55F89E8, 0x58, 0x50, "B cancel 0:101", "the counter of the cancelled rows, ctr.sc"),
]


def main():
    image = o.live.x.load_image()
    if hashlib.sha256(image.blob).hexdigest() != SHA256:
        sys.exit("wrong target")
    raw = (HERE / "orders.rmp").read_bytes()
    if o.start(image) != raw:
        sys.exit("orders.rmp is not what #115 gives")
    print("orders.rmp: %d bytes, the orders placed by #115" % len(raw))
    if o.steps(image, raw) != (HERE / "steps.tsv").read_text():
        sys.exit("steps.tsv is not what #115 gives")
    print("steps.tsv: %d steps give the same results and files" % (len(o.STEPS) + 2))
    loaded = o.live.Loaded(image, raw)

    def one(line, patches=None):
        w = o.live.Live(image, loaded, patches)
        name, kind, *args = line.split()
        ms = o.T0 + 1000
        o.clock(w, ms)
        try:
            return o.run(w, name, ms, kind, args), w.file()
        except (o.live.x.Halt, AssertionError) as error:
            return repr(error), b""

    for at, old, new, line, what in CONTROLS:
        if image.blob[image.offset(at)] != old:
            sys.exit("%#x is not %#x" % (at, old))
        good, bad = one(line), one(line, {at: new})
        if good == bad or not bad[1]:
            sys.exit("the change at %#x is not seen, or the run stops: %s" % (at, bad[0]))
        print("%#x %#04x -> %#04x (%s): %s -> %s%s" % (at, old, new, what, good[0], bad[0], ", another file" if good[1] != bad[1] else ""))


if __name__ == "__main__":
    main()
