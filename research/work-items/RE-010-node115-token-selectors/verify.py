#!/usr/bin/env python3
"""Compare token key selectors, three collectors and two request wrappers of node #115 with rebuilt Rust."""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "token_selectors_base", HERE.parent / "RE-010-node115-selection-collectors/verify.py")
base = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(base)
d, place, imports, check = base.d, base.place, base.imports, base.check
PLT, GOT = base.PLT, base.GOT
SOURCES = ("keys.rs", "oracle.rs", "spot_send.rs")


def selector(drop_error, insert, drop_set, dying_next=0x2443a40):
    return [("drop_in_place", PLT, drop_error), ("insert", PLT, insert), ("dying_next", PLT, dying_next),
            ("rop", PLT, drop_set), base.RESUME, base.CLEANUP]


# start: (record name, symbol pattern, operands in order as (symbol part, relocation kind, destination))
TARGETS = {
    0x2785b80: ("collect", "11try_process", base.collector(0x22be440, 0x2443a40, 0x277e390)),
    0x50f9720: ("collect", "11try_process", base.collector(0x5345f40, 0x51e4c80, 0x50f0280)),
    0x50fba80: ("collect", "11try_process", base.collector(0x5346220, 0x51e4c80, 0x50f0280)),
    0x2a1eb80: ("token_keys-inlined", "5probe11keys_inline", selector(0x29ec3c0, 0x26d5bb0, 0x2474630)),
    0x245b670: ("token_keys", "5probe9keys_call", selector(0x2436940, 0x243d590, 0x242a8d0)),
    0x5434c30: ("token_keys", "5probe9keys_call", selector(0x53db290, 0x51d26b0, 0x524d480, 0x51e4c80)),
    0x59d9710: ("token_keys", "5probe9keys_call", selector(0x5951270, 0x51d26b0, 0x524d480, 0x51e4c80)),
    0x273fdb0: ("oracle-direct", "5probe6oracle", [("oracle_inner", PLT, 0x2bf1e90)]),
    0x534bc90: ("oracle-timed", "5probe6oracle", [("oracle_inner", PLT, 0x54ce5a0)]),
    0x245b750: ("spot_send", "5probe9spot_send", [("7account", PLT, 0x2a8a770),
                                                 ("parse_user", GOT, (0x64e0b88, 0x150d640)),
                                                 ("spot_send_inner", PLT, 0x2c00460)]),
}
# 0x2a1eb80 uses another copy of the set drop than 0x245b670, so it has a build of its own.
base.COPIES = {0x59d9710: "recording", 0x2a1eb80: "direct_inlined"}
base.HERE, base.SOURCES, base.TARGETS, base.DEPENDENCY = HERE, SOURCES, TARGETS, {"collect": "rust-core"}

if __name__ == "__main__":
    base.main()
