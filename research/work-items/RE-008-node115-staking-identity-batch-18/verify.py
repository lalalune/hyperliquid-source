#!/usr/bin/env python3
"""Rebuild probe.rs and compare the #115 governance vote function.

Uses the verifiers of batches 1 to 10, with the ThinLTO build of batch 6 and
the constant comparison of batch 10.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_identity_batch_10", HERE.parent / "RE-008-node115-staking-identity-batch-10/verify.py")
batch_10 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(batch_10)
batch_4, base = batch_10.batch_4, batch_10.base
require = base.require

PC32, PLT32, GOTPCREL = batch_10.PC32, base.PLT32, base.GOTPCREL
# lea
batch_4.OPCODES[PC32] = [b"\x48\x8d\x3d", b"\x48\x8d\x15"]
# mov, call
batch_4.OPCODES[GOTPCREL] = [b"\x4c\x8b\x3d", b"\xff\x15"]
# Panic text and location (file, line, column).
TEXT_AT, PLACE_AT = 0x7C624D, 0x647DC88
# Pointer slots and the functions they hold.
SLOTS = {0x64e7980: 0x4221a90, 0x64df4a0: 0x635de30, 0x64df770: 0x1680bd0}

base.HERE = HERE
base.FUNCTIONS = {
    "vote": (0x3c33f10, 0x3c348ae, [
        (0x66, GOTPCREL, "memcmp", 0x64DFB50, "memcmp"),
        (0x116, PLT32, "binary_search_by", 0x455BA20, "ring search, proposals (contract)"),
        (0x201, GOTPCREL, "memcmp", 0x64DFB50, "memcmp"),
        (0x2A8, PLT32, "binary_search_by", 0x4557170, "ring search, votes (contract)"),
        (0x2E1, GOTPCREL, "delegated", 0x64E7980, "delegated stake, 0x4221a90 (contract)"),
        (0x32E, PLT32, "extend", 0x4221CA0, "extend delegation locks (contract)"),
        (0x3B3, GOTPCREL, "memcmp", 0x64DFB50, "memcmp"),
        (0x434, PLT32, "binary_search_by", 0x4556850, "ring search, accounts (contract)"),
        (0x595, PLT32, "from_i", 0x3DA9870, "votes, tree to list (contract)"),
        (0x617, PLT32, "dying_next", 0x3908D80, "step of the owning tree iterator (contract)"),
        (0x65D, PLT32, "binary_search_by", 0x4557170, "ring search, votes (contract)"),
        (0x6B5, PLT32, "FromI", 0x388A130, "votes, ring to tree (contract)"),
        (0x6D4, PLT32, "Drop", 0x392F690, "drop the old vote tree (contract)"),
        (0x742, PLT32, "insert_mut", 0x454C990, "ring insert (contract)"),
        (0x767, GOTPCREL, "_rjem_sdallocx", 0x64DF4A0, "deallocate"),
        (0x7FC, GOTPCREL, "memcmp", 0x64DFB50, "memcmp"),
        (0x8CE, PLT32, "insert_entry", 0x370A660, "tree insert (contract)"),
        (0x93E, PC32, ".rodata", 0x7C624D, "panic text"),
        (0x945, PC32, ".data.rel.ro", 0x647DC88, "panic location, l1_map/entry.rs:64:17"),
        (0x950, GOTPCREL, "expect_failed", 0x64DF770, "panic"),
        (0x97E, PLT32, "_Unwind_Resume", 0x63F0A50, "resume unwinding"),
        (0x99A, PLT32, "_Unwind_Resume", 0x63F0A50, "resume unwinding")]),
}
batch_10.CONSTANTS.clear()
batch_10.CONSTANTS.update({("vote", at): size for at, size in {
    0x93e: 20}.items()})
# Source edits that must stop the function from matching.
NAME = "vote"
base.SOURCE_CONTROLS = [(NAME, before, after) for before, after in [
    ("Missing = 0x114", "Missing = 0x113"),
    ("Voted = 0x115", "Voted = 0x113"),
    ("Stake = 0x116", "Stake = 0x113"),
    ("Ended = 0x117", "Ended = 0x113"),
    ("if *now > proposal.end {", "if *now >= proposal.end {"),
    ("if proposal.votes.contains_key(user) {", "if !proposal.votes.contains_key(user) {"),
    ("if weight == Wei(0) {", "if weight <= Wei(1) {"),
    ("|until| *now < until", "|until| *now <= until"),
    ("checked_mul(4)", "checked_mul(2)"),
    ("checked_mul(4).map_or(self, Wei)", "checked_mul(4).map_or(Wei(u64::MAX), Wei)"),
    ("                    account.locked_until = None;\n", ""),
    ("self.demote(32)", "self.demote(31)"),
    ("rows.len() >= 64", "rows.len() >= 65"),
    ("        locked_until: Option<Moment>,\n", "        pad: u64,\n        locked_until: Option<Moment>,\n"),
]]


def check_data(node):
    """The panic text and location, and the pointer slots named by the plan."""
    require(node.read(TEXT_AT, 20) == b"Out of bounds access", "panic text")
    length, *place = struct.unpack("<QII", node.read(PLACE_AT + 8, 16))
    require(place == [64, 17], "location")
    require(node.read(node.relative(PLACE_AT), length) == b"base/src/l1_map/entry.rs", "file")
    for slot, target in SLOTS.items():
        require(node.relative(slot) == target, f"slot {slot:#x}")


if __name__ == "__main__":
    _node = base.Node()
    batch_4.check_slots(_node)
    check_data(_node)
    base.main()
