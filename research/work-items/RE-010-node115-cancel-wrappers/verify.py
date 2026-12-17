#!/usr/bin/env python3
"""Compare cancel wrappers and three string wrapper copies of node #115 with rebuilt Rust."""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "cancel_base", HERE.parent / "RE-010-node115-selection-collectors/verify.py")
base = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(base)
d, place, imports, check = base.d, base.place, base.imports, base.check
PLT, GOT = base.PLT, base.GOT
SOURCES = ("cancels.rs", "strings.rs")
MALLOC, MEMCPY = ("malloc", GOT, (0x64df480, 0x6355830)), ("memcpy", GOT, (0x64df508, "memcpy"))
ALLOC_ERROR = ("handle_error", GOT, (0x64df498, 0x141e264))


def copied(inner, *before):
    return [*before, MALLOC, MEMCPY, ("inner", PLT, inner), ALLOC_ERROR]


# start: (record name, symbol pattern, operands in order as (symbol part, relocation kind, destination))
TARGETS = {
    0x2608d60: ("cancel", "5probe13cancel_direct", copied(0x2c2c470)),
    0x5208370: ("cancel", "5probe12cancel_timed", copied(0x55687e0, ALLOC_ERROR)),
    0x5208530: ("cancel", "5probe12cancel_timed", copied(0x5568930, ALLOC_ERROR)),
    0x250f1e0: ("cancel_by_cloid", "5probe13cancel_direct", copied(0x2c2f7d0)),
    0x5132f80: ("cancel_by_cloid", "5probe12cancel_timed", copied(0x556f420, ALLOC_ERROR)),
    0x5133120: ("cancel_by_cloid", "5probe12cancel_timed", copied(0x556f2c0, ALLOC_ERROR)),
    0x514b920: ("stream", "5probe6stream", copied(0x54cc950)),
    0x532fe80: ("display_name", "5probe12display_name", copied(0x560d4f0)),
    0x5349c80: ("liquidator", "5probe10liquidator", copied(0x55e7850)),
}
base.COPIES = dict.fromkeys((0x5133120, 0x514b920, 0x5208370, 0x532fe80, 0x5349c80), "recording")
base.HERE, base.SOURCES, base.TARGETS, base.DEPENDENCY = HERE, SOURCES, TARGETS, {}

if __name__ == "__main__":
    base.main()
