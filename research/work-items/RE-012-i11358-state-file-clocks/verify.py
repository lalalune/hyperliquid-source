#!/usr/bin/env python3
"""Interpret node #115 again on `clocks.rmp` and compare every row of `blocks.tsv` and `class.tsv`.

The target is read and interpreted by `tools/x86_115.py`; it never runs as a process. Then one
byte of the target is changed at a time: each change must give another table for the rows named.
"""
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE)]
import clocks115 as c  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Address of the byte, its value, the new value, and what the byte is.
BLOCKS = [
    (0x5483A5C, 0x86, 0x87, "the begin step runs only at the begin of a period of the guard"),
    (0x54BA94D, 0x02, 0x03, "the first chain that has the post-only period"),
    (0x54BAC23, 0x38, 0x37, "the 200 blocks"),
    (0x55689EB, 0x75, 0x74, "cancel: the first list of HLP addresses"),
    (0x556F4E7, 0x75, 0x74, "cancelByCloid: the first list of HLP addresses"),
]
CLASSES = [
    (0x5551824, 0x02, 0x03, "-       A cancel 0:999", "a row without `s`"),
    (0x5551849, 0x94, 0x95, "-       S cancel 0:999", "the class of the account against that of the market"),
    (0x45277D0, 0x94, 0x95, "list    A cancel 0:999", "the class of a DEX with a list"),
    (0x555182A, 0x3D, 0x3C, "-       A cancel 0:999", "the place of `s` in the row"),
]


def main():
    image = c.x.load_image()
    if hashlib.sha256(image.blob).hexdigest() != SHA256:
        sys.exit("wrong target")
    raw = (HERE / "clocks.rmp").read_bytes()
    if c.first((c.CANCELS / "orders.rmp").read_bytes()) != raw:
        sys.exit("clocks.rmp is not what `first` gives")
    for name, make, rows in (("class.tsv", c.classes, c.CLASSES), ("blocks.tsv", c.blocks, c.BLOCKS)):
        if make(image, raw) != (HERE / name).read_text():
            sys.exit(name + " is not what #115 gives")
        print("%s: %d rows give the same results, words and files" % (name, len(rows)), flush=True)
    print("the begin step from its caller gives the same three words in each block")

    def table(make, lines, patches=None, **more):
        try:
            return make(image, raw, patches, lines=lines, **more)
        except (c.x.Halt, AssertionError) as error:
            sys.exit("the changed target stops: %r" % error)

    first = c.BLOCKS[:7]
    good = table(c.blocks, first, check=False).splitlines()
    for at, old, new, what in BLOCKS:
        if image.blob[image.offset(at)] != old:
            sys.exit("%#x is not %#x" % (at, old))
        bad = table(c.blocks, first, {at: new}, check=False).splitlines()
        n = next((n for n, rows in enumerate(zip(good, bad)) if rows[0] != rows[1]), None)
        if n is None:
            sys.exit("the change at %#x is not seen" % at)
        words = [" ".join(rows[n].split("\t")[1:5:3]) for rows in (good, bad)]
        print("%#x %#04x -> %#04x (%s): block %d, %s -> %s" % (at, old, new, what, n + 1, *words), flush=True)
    for at, old, new, line, what in CLASSES:
        if image.blob[image.offset(at)] != old:
            sys.exit("%#x is not %#x" % (at, old))
        good, bad = (table(c.classes, [line], patches).split("\t") for patches in (None, {at: new}))
        if good[4:6] == bad[4:6]:
            sys.exit("the change at %#x is not seen" % at)
        print("%#x %#04x -> %#04x (%s): %s, s = %s -> %s, s = %s" % (at, old, new, what, *good[4:6], *bad[4:6]), flush=True)


if __name__ == "__main__":
    main()
