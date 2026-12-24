#!/usr/bin/env python3
"""Rebuild votes.rs and compare the complete #115 vote drain of the jailing tracker.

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
PANIC_IN_CLEANUP = 0x64DF4C0

v.HERE = HERE
v.UNITS = {"votes.rs": 16}
v.OPCODES = {PLT32: [b"\xe8"], GOTPCREL: [b"\xff\x15"]}
v.FUNCTIONS = {
    "take_votes": ("votes.rs", "take_votes", 0x3676A30, 0x3676C32, [
        (0x25, PLT32, "L1Map", 0x3CE5FF0, "remove the target's row"),
        (0x73, PLT32, "L1Map", 0x3CE63B0, "remove the unit entry"),
        (0x92, PLT32, "VecDeque", 0x458E100, "drop ring rows, second miss"),
        (0xD6, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release the time ring"),
        (0x147, PLT32, "dying_next", 0x390FEB0, "drain the time tree"),
        (0x179, PLT32, "BTreeMap", 0x3931DB0, "drop the emptied tree"),
        (0x183, PLT32, "VecDeque", 0x458E100, "drop ring rows, hit"),
        (0x19D, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release the ring"),
        (0x1CE, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release the ring, unwinding"),
        (0x1D6, PLT32, "_Unwind_Resume", v.UNWIND, "resume unwinding"),
        (0x1E8, PLT32, "", 0x36CDF70, "drop the votes, unwinding"),
        (0x1F0, PLT32, "", 0x36D5620, "drop the inner map, unwinding"),
        (0x1F8, PLT32, "_Unwind_Resume", v.UNWIND, "resume unwinding"),
        (0x1FE, GOTPCREL, "panic_in_cleanup", PANIC_IN_CLEANUP, "panic during cleanup")]),
}
v.CALLEES = {("take_votes", 0x25): 950, ("take_votes", 0x92): 262, ("take_votes", 0x183): 262}
v.SOURCE_CONTROLS = [("take_votes", a, b) for a, b in [
    ("let (votes, _) =", "let (votes, _times) ="),
    ("let _other = &row.1;\n            row.0", "row.0"),
    ("        let mut collected = collected;\n        let (votes, _) = collected.remove(&())?;",
     "        let (votes, _) = { collected }.remove(&())?;"),
    ("before: [u64; 3]", "before: [u64; 4]"),
    ("type Time = (i32, u32, u32);", "type Time = (i32, u32, u64);"),
    ("type Target = (L1Map<(), Collected>, u64);", "type Target = (L1Map<(), Collected>, u128);"),
]]

if __name__ == "__main__":
    v.main()
