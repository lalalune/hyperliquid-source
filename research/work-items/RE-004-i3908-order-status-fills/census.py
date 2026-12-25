#!/usr/bin/env python3
"""Compare the Rust rebuild of node #115 0x2d3abc0 and 0x2d3aeb0 with the node. MIT.

Same options and checks as census.py of RE-004-i3908-fill-summaries, whose code runs here on two
other functions. The two tables of powers of ten have equal contents, so their addresses are checked too.
"""
import importlib.util
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("i3908_order_status_base", HERE.parent / "RE-004-i3908-fill-summaries/census.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

TABLES = {"5fills5POW10": 0x5ED748, "6powers10SIZE_POW10": 0x60D448}
MAGIC, TABLE = base.FLOAT[:2], base.FLOAT[2][1]
PRICE, SIZE = (("5fills5POW10", TABLE), ("6powers10SIZE_POW10", TABLE))
PERP, SPOT = (row[5] for row in base.FUNCTIONS)

base.HERE, base.REL = HERE, HERE.relative_to(base.shared.ROOT).as_posix()
base.FUNCTIONS = [
    ("5fills4perp", 0x2D3ABC0, 0x2D3AEA7, "node115-i3908-order-status-perp-2d3abc0",
     "Perp order status: total size and average price of the fills, or resting (0x2d3abc0)",
     PERP[:6] + [*MAGIC, PRICE, SIZE] + PERP[9:]),
    ("5fills4spot", 0x2D3AEB0, 0x2D3B1AB, "node115-i3908-order-status-spot-2d3aeb0",
     "Spot order status: total size and average price of the fills, or resting (0x2d3aeb0)",
     [*MAGIC, PRICE, SIZE] + SPOT[3:]),
]
_check_fields = base.check_fields


def check_fields(target, rows, which):
    _check_fields(target, rows, which)
    start, end = base.FUNCTIONS[which][1:3]
    body = target.body(start, end)
    for row in rows:
        for part, address in TABLES.items():
            at = row["offset"]
            if part in row["symbol"] and start + at + struct.unpack_from("<i", body, at)[0] - row["addend"] != address:
                raise ValueError(f"field +{at:#x} refers to the wrong table, expected {address:#x}")


base.check_fields = check_fields
Target, check, verify = base.Target, base.check, base.verify

if __name__ == "__main__":
    base.main()
