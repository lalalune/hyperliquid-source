#!/usr/bin/env python3
"""Rebuild eligibility.rs and compare the complete #115 validator eligibility collector.

Uses the verifier of RE-008-node115-staking-lock-and-debit-identity.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_lock_and_debit", HERE.parent / "RE-008-node115-staking-lock-and-debit-identity/verify.py")
v = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v)
PLT32, GOTPCREL = v.PLT32, v.GOTPCREL
CALLS = [(0x1C6, "binary_search_by", 0x4554CB0, "ring search, profiles", 455),
         (0x2F1, "search_tree", 0x35BDFB0, "tree search, owners", 243),
         (0x336, "binary_search_by", 0x45523A0, "ring search, validators of an owner", 509),
         (0x3FC, "binary_search_by", 0x4551930, "ring search, owners", 455)]

v.HERE = HERE
v.UNITS = {"eligibility.rs": 6}
v.OPCODES = {PLT32: [b"\xe8"], GOTPCREL: [b"\xff\x15"]}
v.FUNCTIONS = {
    "eligible": ("eligibility.rs", "from_iter_in_place", 0x3D5D540, 0x3D5DAA8, sorted(
        [(at, PLT32, name, to, role) for at, name, to, role, _ in CALLS]
        + [(at, GOTPCREL, "memcmp", v.MEMCMP, "memcmp") for at in (0x165, 0x225, 0x4B5)]
        + [(0x55C, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release the row buffer"),
           (0x564, PLT32, "_Unwind_Resume", v.UNWIND, "resume unwinding")])),
}
v.CALLEES = {("eligible", at): size for at, _, _, _, size in CALLS}
v.SOURCE_CONTROLS = [("eligible", a, b) for a, b in [
    ("Wei(own[0]) < state.min_self_stake", "Wei(own[0]) <= state.min_self_stake"),
    ("own[0]", "own[1]"),
    ("if stake != Wei(0) {\n                    *any_stake", "if stake == Wei(0) {\n                    *any_stake"),
    ("row.0 = validator;\n                Some((row.0, stake))", "Some((validator, stake))"),
    ("between: [u64; 63]", "between: [u64; 64]"),
    ("&& state.min_self_stake != Wei(0)", "&& state.min_self_stake != Wei(1)"),
]]

if __name__ == "__main__":
    v.main()
