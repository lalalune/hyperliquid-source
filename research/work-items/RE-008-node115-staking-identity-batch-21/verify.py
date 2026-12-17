#!/usr/bin/env python3
"""Rebuild probe.rs and compare the #115 jail expiry function.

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
# mov, lea
batch_4.OPCODES[PC32] = [b"\x8b\x05", b"\x48\x8d\x2d", b"\x48\x8d\x05", b"\x48\x8d\x3d", b"\x48\x8d\x0d",
    b"\x4c\x8d\x05"]
# call
batch_4.OPCODES[GOTPCREL] = [b"\xff\x15"]
# Source locations: file, line, column.
LOCATIONS = {0x6476878: (b"l1/src/c_staking/jailing.rs", 199, 36),
             0x63FE278: (b"/library/std/src/sync/once.rs", 219, 20)}
# Pointer slots and the functions they hold.
SLOTS = {0x64df4a0: 0x635de30, 0x64df9f0: 0x5c87d50}
# Relocations into the middle of a lazy static, at its once state.
ADDENDS = {0x131: 0x14, 0xaea: 0x14}

base.HERE = HERE
base.FUNCTIONS = {
    "expire": (0x3c35fe0, 0x3c36b95, [
        (0x115, PLT32, "from_iter", 0x3D6E9D0, "collect the targets whose votes have passed (contract)"),
        (0x131, PC32, "settings4FLAG", 0x64F01D8, "state of the process-wide value"),
        (0x177, PC32, ".data.rel.ro", 0x6476878, "caller location, jailing.rs:199"),
        (0x1C6, PLT32, "Tracker4take", 0x3689390, "take one target out (contract)"),
        (0x1D8, PLT32, "BTreeMap", 0x3935FE0, "drop the taken votes (contract)"),
        (0x211, GOTPCREL, "_rjem_sdallocx", 0x64DF4A0, "deallocate"),
        (0x2A3, PLT32, "retain_mut", 0x454EEB0, "ring retain, jail deadlines (contract)"),
        (0x38D, PLT32, "from_iter", 0x3DA86B0, "tree to list (contract)"),
        (0x427, PLT32, "dying_next", 0x3905A40, "step of the old tree drop (contract)"),
        (0x567, PLT32, "ExtractIf", 0x38781C0, "tree retain step, jail deadlines (contract)"),
        (0x630, PLT32, "from_iter", 0x3DA86B0, "tree to list (contract)"),
        (0x6C7, PLT32, "dying_next", 0x3905A40, "step of the old tree drop (contract)"),
        (0x720, PLT32, "retain_mut", 0x454F870, "ring retain, manual unjails (contract)"),
        (0x7D9, PLT32, "from_iter", 0x3DA86B0, "tree to list (contract)"),
        (0x877, PLT32, "dying_next", 0x3905A40, "step of the old tree drop (contract)"),
        (0x937, PLT32, "ExtractIf", 0x3878630, "tree retain step, manual unjails (contract)"),
        (0x9F7, PLT32, "from_iter", 0x3DA86B0, "tree to list (contract)"),
        (0xA97, PLT32, "dying_next", 0x3905A40, "step of the old tree drop (contract)"),
        (0xACE, PC32, "settings4FLAG", 0x64F01C0, "the process-wide value"),
        (0xAEA, PC32, "settings4FLAG", 0x64F01D8, "state of the process-wide value"),
        (0xAF1, PC32, "anon.", 0x63FE250, "first-use closure vtable"),
        (0xAF8, PC32, "anon.", 0x63FE278, "first-use caller location"),
        (0xB08, GOTPCREL, "Once4call", 0x64DF9F0, "std Once::call"),
        (0xB80, PLT32, "_Unwind_Resume", 0x63F0A50, "resume unwinding"),
        (0xBA9, GOTPCREL, "_rjem_sdallocx", 0x64DF4A0, "deallocate"),
        (0xBB1, PLT32, "_Unwind_Resume", 0x63F0A50, "resume unwinding")]),
}
batch_10.CONSTANTS.clear()
# Source edits that must stop the function from matching.
NAME = "expire"
base.SOURCE_CONTROLS = [(NAME, before, after) for before, after in [
    ("if !expired.is_empty() {", "if expired.is_empty() {"),
    ("            if !expired.is_empty() {\n                settings::load();\n            }\n", ""),
    ("self.tracker.take(id, 1);", "self.tracker.take(id, 2);"),
    ("                self.tracker.take(id, 1);\n", ""),
    ("self.demote(32)", "self.demote(31)"),
    ("            self.demote(32);\n", ""),
    ("            self.jailed_until.retain(", "            self.unjailed_at.retain("),
    ("a: [u64; 3],", "a: [u64; 4],"),
    ("b: [u64; 27],", "b: [u64; 28],"),
    ("        other: u64,\n", "        other: [u64; 2],\n"),
]]


_check_bindings, _evaluate = base.check_bindings, base.evaluate


def check_bindings(name, target, relocations):
    """As in batch 4. `evaluate` checks the addends."""
    _check_bindings(name, target, [(at, kind, -4, symbol) for at, kind, _, symbol in relocations])


def evaluate(node, found):
    for name, (_, relocations, _) in found.items():
        for at, _, addend, _ in relocations:
            require(addend == ADDENDS.get(at, -4), f"{name} addend {at:#x}")
    return _evaluate(node, found)


base.check_bindings, base.evaluate = check_bindings, evaluate


def check_data(node):
    """The panic locations and pointer slots named by the plan."""
    for at, (path, *place) in LOCATIONS.items():
        length, *found = struct.unpack("<QII", node.read(at + 8, 16))
        require(found == place, f"location {at:#x}")
        require(node.read(node.relative(at), length).endswith(path), f"location file {at:#x}")
    for slot, target in SLOTS.items():
        require(node.relative(slot) == target, f"slot {slot:#x}")


if __name__ == "__main__":
    _node = base.Node()
    batch_4.check_slots(_node)
    check_data(_node)
    base.main()
