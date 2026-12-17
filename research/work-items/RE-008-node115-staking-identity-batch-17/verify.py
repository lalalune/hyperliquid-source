#!/usr/bin/env python3
"""Rebuild probe.rs and compare the #115 stake requirement counter.

Uses the verifiers of batches 1 to 10, with the ThinLTO build of batch 6 and
the constant comparison of batch 10. The jump table is compared as a constant.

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
batch_4.OPCODES[PC32] = [b"\x48\x8d\x0d", b"\x48\x8d\x35", b"\x48\x8d\x15", b"\x48\x8d\x05",
    b"\x48\x8d\x3d"]
# mov, call
batch_4.OPCODES[GOTPCREL] = [b"\x4c\x8b\x2d", b"\xff\x15"]
TABLE = 0x60AEEC
# Panic locations: file, line, column.
LOCATIONS = {0x644D8B8: (b"/exchange/stake_requirement.rs", 64, 30),
             0x644E6D0: (b"/core/src/iter/traits/accum.rs", 204, 1)}
# Pointer slots and the functions they hold.
SLOTS = {0x64e0f78: 0x162a9a0, 0x64e0aa0: 0x16290d0, 0x64df520: 0x1681da0, 0x64df4c0: 0x1680cab}
# The latest time is read in three parts.
ADDENDS = {0x5fb: 0x0, 0x602: 0x4}

base.HERE = HERE
base.FUNCTIONS = {
    "category_count": (0x2c58c70, 0x2c59351, [
        (0x22, PC32, ".rodata.category_count", 0x60AEEC, "jump table"),
        (0x68, PC32, ".data.rel.ro", 0x644D8B8, "sum location, stake_requirement.rs:64:30"),
        (0x72, PLT32, "total", 0x292DEB0, "sum of the per-dex counts (contract)"),
        (0xAF, GOTPCREL, "memcmp", 0x64DFB50, "memcmp"),
        (0x170, PLT32, "outcome_deployer", 0x420E470, "active outcome deployer check (contract)"),
        (0x187, PLT32, "UserError", 0x3D08DF0, "drop the lookup error (contract)"),
        (0x1F1, PLT32, "collect_tokens", 0x451EAE0, "token set by chain (contract)"),
        (0x275, PLT32, "collect_held", 0x22C08F0, "token set by user (contract)"),
        (0x2F7, PLT32, "dying_next", 0x2444C50, "step of the owning set iterator (contract)"),
        (0x3C6, PLT32, "binary_search_by", 0x24C9340, "ring search, phases (contract)"),
        (0x4C6, PLT32, "binary_search_by", 0x24C6380, "ring search, times (contract)"),
        (0x549, GOTPCREL, "time_add", 0x64E0F78, "time of day add (contract)"),
        (0x5BB, GOTPCREL, "date_add", 0x64E0AA0, "date add (contract)"),
        (0x5FB, PC32, "anon.", 0x4679D4, "latest time, seconds"),
        (0x602, PC32, "anon.", 0x4679D8, "latest time, fraction"),
        (0x609, PC32, "anon.", 0x4679D0, "latest time"),
        (0x647, PLT32, "dying_next", 0x2444C50, "step of the owning set iterator (contract)"),
        (0x663, PLT32, "binary_search_by", 0x24C53B0, "ring search, roles (contract)"),
        (0x696, PC32, ".data.rel.ro", 0x644E6D0, "count location, core accum.rs:204:1"),
        (0x69C, GOTPCREL, "panic_const_add_overflow", 0x64DF520, "add overflow panic"),
        (0x6C7, PLT32, "dying_next", 0x2444C50, "step of the owning set iterator (contract)"),
        (0x6D7, PLT32, "_Unwind_Resume", 0x63F0A50, "resume unwinding"),
        (0x6DD, GOTPCREL, "panic_in_cleanup", 0x64DF4C0, "panic while unwinding")]),
}
batch_10.CONSTANTS.clear()
batch_10.CONSTANTS.update({("category_count", at): size for at, size in {
    0x22: 16, 0x609: 12}.items()})
# Source edits that must stop the function, or its data, from matching.
NAME = "category_count"
base.SOURCE_CONTROLS = [(NAME, before, after) for before, after in [
    ("i64 = 15_811_200", "i64 = 15_552_000"),
    ("== Some(&Phase::P0)", "== Some(&Phase::P1)"),
    ("== Some(&Phase::P0)", "!= Some(&Phase::P0)"),
    ("None => true,", "None => false,"),
    ("now <= time.plus_secs", "now < time.plus_secs"),
    ("now <= time.plus_secs", "now >= time.plus_secs"),
    (".is_ok();", ".is_err();"),
    ("exchange.roles.contains_key(user)", "!exchange.roles.contains_key(user)"),
    ("        C2,\n        C3,\n", "        C3,\n        C2,\n"),
    ("Last = 0x1a1", "Last = 0x1a2"),
    ("262_142 << 13", "262_141 << 13"),
    ("secs: 86399", "secs: 86398"),
    ("gap5: [u8; 2]", "gap5: [u8; 3]"),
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


_constant, _build, _objects = batch_10.constant, base.build, []


class Object(base.Object):
    def __init__(self, data):
        super().__init__(data)
        _objects.append(self)


def constant(item, name, size):
    """As in batch 10, searching every object of the build: ThinLTO moves the latest time.

    The jump table is filled in as the linker would at the node's addresses."""
    if name == f".rodata.{NAME}":
        rows = struct.iter_unpack("<QQq", item.body(item.heads[item.names.index(f".rela{name}")]))
        return b"".join(struct.pack("<i", base.FUNCTIONS[NAME][0] + addend - at - TABLE) for at, _, addend in rows)
    return next((data for o in [item, *_objects] if (data := _constant(o, name, size))), b"")


def build(source):
    _objects.clear()
    return _build(source)


base.Object, batch_10.constant, base.build = Object, constant, build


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
