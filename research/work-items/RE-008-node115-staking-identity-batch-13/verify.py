#!/usr/bin/env python3
"""Rebuild probe.rs and compare the #115 reward staging step.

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
# movsd, unpcklps, subpd, ucomisd, subsd, lea
batch_4.OPCODES[PC32] = [b"\xf2\x0f\x10\x0d",
                         b"\x0f\x14\x0d",
                         b"\x66\x0f\x5c\x0d",
                         b"\x66\x0f\x2e\x05",
                         b"\xf2\x0f\x10\x15",
                         b"\xf2\x0f\x5c\x05",
                         b"\x66\x0f\x2e\x15",
                         b"\x48\x8d\x35"]
MEMCMP, REPORT, REPORT_BODY = batch_4.MEMCMP, 0x64E4EA8, 0x4524E40
MINUS_AT, PLUS_AT = 0x6487478, 0x6487460
TOP = 2.0 ** 64
VALUES = {0x4590B8: 1.01, 0x459090: TOP, 0x459360: 2.0 ** 63, 0x458D58: TOP - 2048}
LOCATIONS = {MINUS_AT: (b"l1/src/qtys/impl_wei.rs", 6), PLUS_AT: (b"l1/src/qtys/mod.rs", 835)}
# The function is the `next` of a `Map` iterator; its symbol carries no name of ours.
SYMBOL, NAME = "core..iter..adapters..map..Map", "stage_reward"


class Object(base.Object):
    """An object whose `Map::next` symbol is listed as `stage_reward`."""

    def __init__(self, data):
        super().__init__(data)
        self.symbols = [(s[0].replace(SYMBOL, NAME), *s[1:]) for s in self.symbols]


base.Object = Object
base.HERE = HERE
base.FUNCTIONS = {
    NAME: (0x3D66500, 0x3D66A5D, [
        (0x6C, PLT32, "tree_step", 0x37C2EF0, "B-tree iterator step (contract)"),
        (0xD9, GOTPCREL, "memcmp", MEMCMP, "memcmp, profiles"),
        (0x183, PLT32, "position", 0x4554CB0, "ring search, profiles (contract)"),
        (0x1FE, GOTPCREL, "memcmp", MEMCMP, "memcmp, active set"),
        (0x28F, PLT32, "position", 0x4553FD0, "ring search, active set (contract)"),
        (0x30C, GOTPCREL, "memcmp", MEMCMP, "memcmp, jailed set"),
        (0x3CD, PC32, ".LCPI", 0x4590B8, "1.01"),
        (0x3E4, PC32, ".LCPI", 0x451210, "integer to float, exponents"),
        (0x3EC, PC32, ".LCPI", 0x450170, "integer to float, offsets"),
        (0x437, PC32, ".LCPI", 0x459090, "2^64"),
        (0x44B, PC32, ".LCPI", 0x459090, "2^64"),
        (0x463, PC32, ".LCPI", 0x459360, "2^63"),
        (0x484, PC32, ".LCPI", 0x458D58, "largest double below 2^64"),
        (0x4D7, PLT32, "entry", 0x3CCDF00, "staged reward entry (contract)"),
        (0x4DF, PLT32, "or_default", 0x3F16C10, "staged reward row (contract)"),
        (0x4F5, PC32, "anon.", MINUS_AT, "report location, impl_wei.rs:6"),
        (0x500, GOTPCREL, "report", REPORT, "report, 0x4524e40 (contract)"),
        (0x541, PC32, "anon.", PLUS_AT, "report location, qtys/mod.rs:835"),
        (0x549, GOTPCREL, "report", REPORT, "report, 0x4524e40 (contract)")]),
}
# Compiler data that must equal the node's. The two report locations hold
# pointers, so only the node's side of them is checked.
batch_10.CONSTANTS.clear()
batch_10.CONSTANTS.update({(NAME, at): size for at, size in {
    0x3CD: 8, 0x3E4: 16, 0x3EC: 16, 0x437: 8, 0x44B: 8, 0x463: 8, 0x484: 8}.items()})
# Source edits that must stop the function, or its data, from matching.
base.SOURCE_CONTROLS = [(NAME, before, after) for before, after in [
    ("let signer = p.signer;", "let signer = user;"),
    ("if !active.contains_key(&signer) ||", "if active.contains_key(&signer) ||"),
    (" || self.jailed.contains(&signer)", " || !self.jailed.contains(&signer)"),
    (" || self.jailed.contains(&signer)", ""),
    ("(0.0..=1.01).contains(&f)", "(0.0..=1.02).contains(&f)"),
    ("(0.0..=1.01).contains(&f)", "(0.0..1.01).contains(&f)"),
    ("if !x.is_finite() {", "if x.is_nan() {"),
    ("f64 = 18446744073709551616.0", "f64 = 9223372036854775808.0"),
    ("if reward != Wei(0) {", "{"),
    ("*reserve = before.minus(reward);", "*reserve = before.plus(reward);"),
    ("row.add(Wei(before.0 - reserve.0));", "row.add(reward);"),
    ("(user, Some(reward))\n", "(signer, Some(reward))\n"),
    ("(*u, s.wei)", "(*u, s.other)"),
    ("Wei(self.0.saturating_add(r.0))", "Wei(self.0.wrapping_add(r.0))"),
]]


def check_data(node):
    """Float constants, report locations and the report slot named by the plan."""
    for at, value in VALUES.items():
        require(struct.unpack("<d", node.read(at, 8))[0] == value, f"constant {at:#x}")
    for at, (name, line) in LOCATIONS.items():
        length, row = struct.unpack("<QI", node.read(at + 8, 12))
        require((length, row) == (len(name), line), f"location {at:#x}")
        require(node.read(node.relative(at), length) == name, f"file {at:#x}")
    require(node.relative(REPORT) == REPORT_BODY, "report slot")


if __name__ == "__main__":
    _node = base.Node()
    batch_4.check_slots(_node)
    check_data(_node)
    base.main()
