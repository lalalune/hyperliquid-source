#!/usr/bin/env python3
"""Rebuild probe.rs and compare the complete #115 undelegate function.

Uses the verifiers of batches 1 to 6, with the ThinLTO build of batch 6.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_identity_batch_6", HERE.parent / "RE-008-node115-staking-identity-batch-6/verify.py")
batch_6 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(batch_6)
batch_4, base = batch_6.batch_4, batch_6.base
require = base.require

PC32, PLT32, GOTPCREL = 2, base.PLT32, base.GOTPCREL
batch_4.OPCODES[PC32] = [b"\x48\x8d\x35", b"\x48\x8d\x3d", b"\x48\x8d\x15"]  # lea rsi, rdi, rdx
REPORT, EXPECT = 0x64E4EA8, 0x64DF770
SUB_AT, ADD_AT, INDEX_AT, INDEX_TEXT = 0x6487478, 0x6487460, 0x647DC88, 0x7C624D

NAME = batch_6.NAME = batch_6.SYMBOL = "undelegate"
base.HERE = HERE
base.FLAGS = [*base.FLAGS, "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"]
base.FUNCTIONS = {
    NAME: (0x4221510, 0x4221A8E, [
        (0xC3, GOTPCREL, "memcmp", batch_4.MEMCMP, "memcmp, user lookup"),
        (0x18D, PLT32, "search", 0x4551930, "ring search, users (contract)"),
        (0x20E, PLT32, "entry", 0x3CC7C40, "delegation entry (contract)"),
        (0x2BD, PLT32, "or_default", 0x3F166D0, "refunded account (contract)"),
        (0x2D5, PC32, ".data.rel.ro", SUB_AT, "source line, impl_wei.rs:6"),
        (0x2E0, GOTPCREL, "report", REPORT, "report underflow, delegation"),
        (0x31D, PLT32, "remove", 0x3CE5A20, "remove the delegation (contract)"),
        (0x33D, PLT32, "remove", 0x3CE53D0, "remove the user (contract)"),
        (0x345, PLT32, "drop_in_place", 0x42318D0, "drop the user's empty map"),
        (0x379, PLT32, "entry", 0x3CCE6E0, "validator entry (contract)"),
        (0x381, PLT32, "or_default", 0x3F14A50, "validator totals (contract)"),
        (0x399, PC32, ".data.rel.ro", SUB_AT, "source line, impl_wei.rs:6"),
        (0x3A3, GOTPCREL, "report", REPORT, "report underflow, validator total"),
        (0x42E, PLT32, "entry", 0x3CCD210, "delegator entry (contract)"),
        (0x45F, PLT32, "or_insert_with", 0x3F18E50, "delegator row (contract)"),
        (0x47B, PC32, ".data.rel.ro", SUB_AT, "source line, impl_wei.rs:6"),
        (0x485, GOTPCREL, "report", REPORT, "report underflow, delegator"),
        (0x4DA, PLT32, "remove", 0x3CE4C60, "remove the delegator (contract)"),
        (0x4FC, PLT32, "remove", 0x3CE8A30, "remove the validator (contract)"),
        (0x504, PLT32, "drop_in_place", 0x42341E0, "drop the validator's empty map"),
        (0x533, PC32, ".rodata", INDEX_TEXT, "ring index text"),
        (0x53A, PC32, ".data.rel.ro", INDEX_AT, "caller location, l1_map/entry.rs:64:17"),
        (0x545, GOTPCREL, "expect_failed", EXPECT, "ring index out of bounds"),
        (0x54C, PC32, ".data.rel.ro", ADD_AT, "source line, qtys/mod.rs:835"),
        (0x554, GOTPCREL, "report", REPORT, "report overflow, refund")]),
}
# Source edits that must stop the function from matching.
base.SOURCE_CONTROLS = [(NAME, before, after) for before, after in [
    ("NotEnoughDelegated = 0x10d", "NotEnoughDelegated = 0x10c"),
    ("Locked = 0x10e", "Locked = 0x10f"),
    ("BelowSelfDelegation = 0x145", "BelowSelfDelegation = 0x146"),
    ("if row.wei < wei {", "if row.wei <= wei {"),
    ("if self.locked_until > now {", "if self.locked_until >= now {"),
    ("pub enum Rule {\n    Checked { min_left: Wei },\n    Unchecked,\n}",
     "pub enum Rule {\n    Unchecked,\n    Checked { min_left: Wei },\n}"),
    ("self.epoch_min = self.epoch_min.min(self.wei);", "self.epoch_min = self.wei;"),
    ("            self.epoch = epoch;\n", ""),
    ("account.wei = account.wei.plus(moved);", "account.wei = account.wei.plus(wei);"),
    ("            rows.remove(&validator);\n", ""),
    ("if delegated.by_user.is_empty() {", "if delegated.total.0 == 0 {"),
    ("delegated.total = delegated.total.minus(wei);", ""),
]]


def check_data(node):
    """Source lines, caller location, text and slots named by the plan."""
    for address, name, line in ((SUB_AT, b"l1/src/qtys/impl_wei.rs", 6), (ADD_AT, b"l1/src/qtys/mod.rs", 835),
                                (INDEX_AT, b"base/src/l1_map/entry.rs", 64)):
        length, place = struct.unpack("<QI", node.read(address + 8, 12))
        require(place == line and node.read(node.relative(address), length) == name, f"line {address:#x}")
    require(node.read(INDEX_TEXT, 20) == b"Out of bounds access", "index text")
    require(node.relative(REPORT) == 0x4524E40 and node.relative(EXPECT) == 0x1680BD0, "slots")


if __name__ == "__main__":
    _node = base.Node()
    batch_4.check_slots(_node)
    check_data(_node)
    base.main()
