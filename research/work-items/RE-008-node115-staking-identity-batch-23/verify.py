#!/usr/bin/env python3
"""Rebuild probe.rs and compare three complete #115 staking functions.

Uses the verifiers of batches 1 to 10, with the ThinLTO build of batch 6 and
the constant comparison of batch 10.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_identity_batch_10", HERE.parent / "RE-008-node115-staking-identity-batch-10/verify.py")
batch_10 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(batch_10)
batch_4, base = batch_10.batch_4, batch_10.base
require = base.require

PC32, PLT32, GOTPCREL = batch_10.PC32, base.PLT32, base.GOTPCREL
MEMCMP = batch_4.MEMCMP
batch_4.OPCODES[PC32] = [b"\x0f\x10\x05"]
batch_4.OPCODES[GOTPCREL] = [b"\xff\x15", b"\x4c\x8b\x2d"]

# RELATIVE GOT pointer slots and the functions they hold in #115.
SLOTS = {
    0x64DF480: 0x6355830,  # _rjem_malloc
    0x64DF498: 0x141E264,  # alloc::raw_vec::handle_error
    0x64DF4C0: 0x1680CAB,  # core::panicking::panic_in_cleanup
}
NAMES = {0x7BBED2: b"jail vote tracker"}

base.HERE = HERE
base.FUNCTIONS = {
    "new_jail_vote_tracker": (0x3C3A010, 0x3C3A0A7, [
        (0x28, GOTPCREL, "_rjem_malloc", 0x64DF480, "jemalloc allocate 17 bytes"),
        (0x34, PC32, "Lanon", 0x7BBED2, "name jail vote tracker"),
        (0x78, GOTPCREL, "handle_error", 0x64DF498, "alloc::raw_vec::handle_error"),
        (0x85, PLT32, "drop_in_place", 0x36D82B0, "drop L1Map<Address, L1Map<Address, Moment>>"),
        (0x8D, PLT32, "_Unwind_Resume", 0x63F0A50, "resume unwinding"),
        (0x93, GOTPCREL, "panic_in_cleanup", 0x64DF4C0, "panic in cleanup"),
    ]),
    "register_time": (0x3C3A0B0, 0x3C3A285, [
        (0x4D, GOTPCREL, "memcmp", MEMCMP, "memcmp, B-tree key search"),
        (0xF6, PLT32, "search", 0x4555050, "ring binary search for register_times (contract)"),
        (0x155, PLT32, "drop_error", 0x3D08DF0, "drop unused UserError::NoProfile (contract)"),
    ]),
    "all_validators": (0x3C3A290, 0x3C3A3EB, [
        (0x149, PLT32, "collect_set", 0x451D300, "collect BTreeSet<Address> from chained iterators (contract)"),
    ]),
}
batch_10.CONSTANTS.clear()
batch_10.CONSTANTS.update({("new_jail_vote_tracker", 0x34): 17})

# Source edits that must stop the named function from matching.
base.SOURCE_CONTROLS = [
    ("new_jail_vote_tracker", "\"jail vote tracker\"", "\"jail vote trackes\""),
    ("new_jail_vote_tracker", "votes: L1Map::new(),\n        name: String::from(\"jail vote tracker\"),",
     "name: String::from(\"jail vote tracker\"),\n        votes: L1Map::new(),"),
    ("register_time", "NoProfile = 0x95,", "NoProfile = 0x96,"),
    ("register_time", "Last = 0x1a1,", "Last = 0x1a2,"),
    ("register_time", "middle: [u8; 0x198],", "middle: [u8; 0x1a0],"),
    ("register_time", "rest: [u32; 4],", "rest: [u32; 5],"),
    ("all_validators", "head: [u8; 0xd0],", "head: [u8; 0xd8],"),
    ("all_validators", "gap: [u8; 0x30],", "gap: [u8; 0x38],"),
    ("all_validators", "tail: [u8; 8],", "tail: [u8; 16],"),
]


def check_data(node):
    """The constant string and RELATIVE pointer slots named by the plan."""
    for at, name in NAMES.items():
        require(node.read(at, len(name)) == name, f"name {at:#x}")
    for slot, target in SLOTS.items():
        require(node.relative(slot) == target, f"slot {slot:#x}")


if __name__ == "__main__":
    _node = base.Node()
    batch_4.check_slots(_node)
    check_data(_node)
    base.main()
