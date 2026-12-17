#!/usr/bin/env python3
"""Rebuild probe.rs and compare the #115 proposal submission function.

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
# lea, movsd, unpcklps, subpd, ucomisd, subsd
batch_4.OPCODES[PC32] = [b"\x48\x8d\x0d", b"\xf2\x0f\x10\x05", b"\x4c\x8d\x3d", b"\x0f\x14\x05",
    b"\x66\x0f\x5c\x05", b"\x66\x0f\x2e\x15", b"\xf2\x0f\x10\x0d", b"\xf2\x0f\x5c\x15",
    b"\x66\x0f\x2e\x0d", b"\x48\x8d\x3d"]
# call, mov
batch_4.OPCODES[GOTPCREL] = [b"\xff\x15", b"\x48\x8b\x1d"]
TOP = 2.0 ** 64
VALUES = {0x455BC0: (300.0, 120.0), 0x459418: (518400.0,), 0x459AC0: (86400.0,), 0x457660: (0.05, 0.1, 0.05, 0.1),
          0x459010: (float("inf"),), 0x459090: (TOP,), 0x459360: (TOP / 2,), 0x458D58: (TOP - 2048,)}
OVERFLOW_AT = 0x6478228
# Pointer slots and the functions they hold.
SLOTS = {0x64e7980: 0x4221a90, 0x64df4a0: 0x635de30, 0x64e0f70: 0x15ed960, 0x64e0f78: 0x162a9a0,
    0x64e0aa0: 0x16290d0, 0x64df848: 0x1681e40}

base.HERE = HERE
base.FUNCTIONS = {
    "propose": (0x3c348b0, 0x3c34fca, [
        (0xDD, GOTPCREL, "delegated", 0x64E7980, "delegated stake, 0x4221a90 (contract)"),
        (0x146, GOTPCREL, "memcmp", 0x64DFB50, "memcmp"),
        (0x1FC, PLT32, "binary_search_by", 0x455BA20, "ring search, proposals (contract)"),
        (0x365, PLT32, "fold", 0x37BFEA0, "count proposals by this user (contract)"),
        (0x393, GOTPCREL, "_rjem_sdallocx", 0x64DF4A0, "deallocate"),
        (0x3A6, GOTPCREL, "_rjem_sdallocx", 0x64DF4A0, "deallocate"),
        (0x3DE, PC32, "LCPI", 0x455BC0, "voting seconds, chains 1 and 2"),
        (0x3F4, PC32, "LCPI", 0x459418, "518400.0"),
        (0x3FE, PC32, "LCPI", 0x459AC0, "86400.0"),
        (0x41A, GOTPCREL, "secs_f64", 0x64E0F70, "seconds to duration (contract)"),
        (0x482, GOTPCREL, "time_add", 0x64E0F78, "time of day add (contract)"),
        (0x4F4, GOTPCREL, "date_add", 0x64E0AA0, "date add (contract)"),
        (0x51A, PC32, "anon.", 0x4679D0, "latest time"),
        (0x541, PC32, "switch.table", 0x457660, "quorum share by kind"),
        (0x551, PC32, "LCPI", 0x451210, "u64 to f64, high words"),
        (0x559, PC32, "LCPI", 0x450170, "u64 to f64, bias"),
        (0x576, PC32, "LCPI", 0x459010, "infinity"),
        (0x584, PC32, "LCPI", 0x459090, "2^64"),
        (0x592, PC32, "LCPI", 0x459090, "2^64"),
        (0x5A6, PC32, "LCPI", 0x459360, "2^63"),
        (0x5C7, PC32, "LCPI", 0x458D58, "largest f64 below 2^64"),
        (0x694, PLT32, "put", 0x3CD9EE0, "proposal insert (contract)"),
        (0x6B5, PLT32, "drop_in_place", 0x3D0EA20, "drop the replaced proposal"),
        (0x6C7, PC32, "anon.", 0x6478228, "filter.rs location"),
        (0x6CD, GOTPCREL, "panic_const_sub_overflow", 0x64DF848, "subtract overflow panic"),
        (0x6E9, PLT32, "_Unwind_Resume", 0x63F0A50, "resume unwinding"),
        (0x6FB, GOTPCREL, "_rjem_sdallocx", 0x64DF4A0, "deallocate"),
        (0x70E, GOTPCREL, "_rjem_sdallocx", 0x64DF4A0, "deallocate"),
        (0x716, PLT32, "_Unwind_Resume", 0x63F0A50, "resume unwinding")]),
}
batch_10.CONSTANTS.clear()
batch_10.CONSTANTS.update({("propose", at): size for at, size in {
    0x3de: 16, 0x3f4: 8, 0x3fe: 8, 0x51a: 12, 0x541: 32, 0x551: 16, 0x559: 16, 0x576: 8, 0x584: 8,
    0x592: 8, 0x5a6: 8, 0x5c7: 8}.items()})
# Source edits that must stop the function, or its data, from matching.
NAME = "propose"
base.SOURCE_CONTROLS = [(NAME, before, after) for before, after in [
    ("title.len() > 50", "title.len() > 51"),
    ("description.len() > 1000", "description.len() > 1001"),
    ("< Wei(1_000_000_000)", "<= Wei(1_000_000_000)"),
    (".count() >= 3", ".count() >= 4"),
    ("Exists = 0x112", "Exists = 0x114"),
    ("Kind::K2 => 0.05", "Kind::K2 => 0.1"),
    ("Kind::K1 => 0.1", "Kind::K1 => 0.2"),
    ("let mut secs = 518400.0", "let mut secs = 604800.0"),
    ("{ 120.0 } else { 300.0 }", "{ 120.0 } else { 600.0 }"),
    ("matches!(chain, 1 | 2)", "matches!(chain, 1..=3)"),
    ("if self.proposals.contains_key(&id) {", "if !self.proposals.contains_key(&id) {"),
    ("262_142 << 13", "262_141 << 13"),
    ("        end: Moment,\n        votes: L1Map<Address, [u64; 2]>,\n",
     "        votes: L1Map<Address, [u64; 2]>,\n        end: Moment,\n"),
]]


_constant, _build, _objects = batch_10.constant, base.build, []


class Object(base.Object):
    def __init__(self, data):
        super().__init__(data)
        _objects.append(self)


def constant(item, name, size):
    """As in batch 10. ThinLTO defines the latest time in another object of the same build."""
    return next((data for o in [item, *_objects] if (data := _constant(o, name, size))), b"")


def build(source):
    _objects.clear()
    return _build(source)


base.Object, batch_10.constant, base.build = Object, constant, build


def check_data(node):
    """Float constants, the panic location and pointer slots named by the plan."""
    for at, values in VALUES.items():
        require(struct.unpack(f"<{len(values)}d", node.read(at, 8 * len(values))) == values, f"constant {at:#x}")
    length, *place = struct.unpack("<QII", node.read(OVERFLOW_AT + 8, 16))
    require(place == [243, 17], "overflow location")
    path = node.read(node.relative(OVERFLOW_AT), length)
    require(path.endswith(b"/core/src/iter/adapters/filter.rs"), "overflow file")
    for slot, target in SLOTS.items():
        require(node.relative(slot) == target, f"slot {slot:#x}")


if __name__ == "__main__":
    _node = base.Node()
    batch_4.check_slots(_node)
    check_data(_node)
    base.main()
