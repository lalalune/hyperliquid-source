#!/usr/bin/env python3
"""Interpret node #115 again and compare `blocks.tsv`, `gate.tsv` and `order.tsv`.

The target is read and interpreted by `tools/x86_115.py`; it never runs as a process.
Then one byte of the target is changed at a time: each change must give another table.
"""
import hashlib
import sys

import bundles115 as b

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
two = lambda image, raw, patches: b.blocks(image, raw, patches, b.BLOCKS[:3])
# Address of the byte, its value, the new value, the table, and what the byte is.
CONTROLS = [
    (0x5867680, 0xC6, 0x36, two, "the tag of a refused bundle"),
    (0x5867A9B, 0x84, 0x85, two, "the branch on the result of the gate"),
    (0x5867AEB, 0xA2, 0xA3, two, "the tag of an admitted nonce"),
    (0x3C3D221, 0x02, 0x01, b.gate, "the CSigner vote that a signer may send"),
    (0x3C3D10C, 0xDC, 0xDD, b.gate, "the vote that a signer in the jail may send"),
    (0x560DCBF, 0x40, 0x48, two, "the counter of attempts, ctr.tn"),
    (0x548CA91, 0x86, 0x87, b.order, "the action that runs first, `noop`"),
]


def main():
    image = b.x.load_image()
    if hashlib.sha256(image.blob).hexdigest() != SHA256:
        sys.exit("wrong target")
    raw = (b.CANCELS / "orders.rmp").read_bytes()
    tables = b.tables(image, raw)
    if set(tables) != {"blocks.tsv", "gate.tsv", "order.tsv"}:
        sys.exit("table census")
    for name, table in tables.items():
        if table != (b.HERE / name).read_text():
            sys.exit(name + " is not what #115 gives")
        print("%s: %d rows, the same" % (name, table.count("\n")))
    good = {table: table(image, raw, None) for table in {row[3] for row in CONTROLS}}
    for at, old, new, table, what in CONTROLS:
        if image.blob[image.offset(at)] != old:
            sys.exit("%#x is not %#x" % (at, old))
        try:
            bad = table(image, raw, {at: new}).splitlines()
        except (b.x.Halt, AssertionError) as error:
            sys.exit("%#x: the run stops: %r" % (at, error))
        good_rows = good[table].splitlines()
        rows = [n for n, (left, right) in enumerate(zip(good_rows, bad), 1) if left != right]
        if len(good_rows) != len(bad):
            rows.append(max(len(good_rows), len(bad)))
        if not rows:
            sys.exit("the change at %#x is not seen" % at)
        print("%#x %#04x -> %#04x (%s): other rows %s" % (at, old, new, what, rows))


if __name__ == "__main__":
    main()
