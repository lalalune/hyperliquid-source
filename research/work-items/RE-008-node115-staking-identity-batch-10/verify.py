#!/usr/bin/env python3
"""Rebuild probe.rs and compare three complete #115 staking functions.

Uses the verifiers of batches 1 to 8, with the ThinLTO build of batch 6. The
constants each function reads from data are compared too, because a wrong lock
duration would not change the code.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import importlib.util
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_identity_batch_8", HERE.parent / "RE-008-node115-staking-identity-batch-8/verify.py")
batch_8 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(batch_8)
batch_4, base = batch_8.batch_4, batch_8.base
require = base.require

PC32, PLT32, GOTPCREL = batch_8.PC32, base.PLT32, base.GOTPCREL
batch_4.OPCODES[PC32] = [b"\x48\x8d\x0d", b"\x48\x8d\x15", b"\x48\x8d\x3d",  # lea rcx, rdx, rdi
                         b"\x4c\x8d\x2d", b"\x4c\x8d\x3d"]  # lea r13, r15
batch_4.OPCODES[GOTPCREL] = [b"\xff\x15", b"\x48\x8b\x2d", b"\x4c\x8b\x25"]  # call, mov rbp, mov r12
MEMCMP, SDALLOCX, RESUME = batch_4.MEMCMP, base.SDALLOCX_SLOT, 0x63F0A50
SECS, TIME_ADD, DATE_ADD = 0x64E0F70, 0x64E0F78, 0x64E0AA0
MAX_TIME, INDEX_TEXT, INDEX_AT = 0x4679D0, 0x7C624D, 0x647DC70
QUEUE_DELAYS, LOCK_DELAYS = 0x450D00, 0x454770
SLOTS = {0x64E5BE8: 0x46F3FC0, 0x64E9650: 0x469B540, SECS: 0x15ED960, TIME_ADD: 0x162A9A0,
         DATE_ADD: 0x16290D0, 0x64E6140: 0x43BBE20, 0x64DF770: 0x1680BD0}

base.HERE = HERE
base.FUNCTIONS = {
    "validate_profile": (0x3C3A700, 0x3C3ADF5, [
        (0x78, GOTPCREL, "private_ip_users", 0x64E5BE8, "users allowed a private IP, 0x46f3fc0 (contract)"),
        (0xA9, GOTPCREL, "memcmp", MEMCMP, "memcmp, private IP set"),
        (0x179, GOTPCREL, "validate_fields", 0x64E9650, "field checks, 0x469b540 (contract)"),
        (0x3F4, PLT32, "tree_step", 0x37C8560, "B-tree iterator step (contract)"),
        (0x54C, GOTPCREL, "memcmp", MEMCMP, "memcmp, signer map"),
        (0x61E, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "release the name"),
        (0x63B, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "release the description"),
        (0x64C, PLT32, "search", 0x455A9E0, "ring search, signer map (contract)"),
        (0x6E9, PLT32, "drop_in_place", 0x3D11330, "drop the profile while unwinding"),
        (0x6F1, PLT32, "_Unwind_Resume", RESUME, "resume unwinding")]),
    "enqueue": (0x36CB770, 0x36CBA51, [
        (0x40, PLT32, "entry", 0x3CD4DE0, "pending entry (contract)"),
        (0xF2, PLT32, "or_default", 0x3F153C0, "pending row (contract)"),
        (0x132, PC32, ".LCPI", QUEUE_DELAYS, "withdrawal delays"),
        (0x14B, GOTPCREL, "secs_f64", SECS, "seconds to duration (contract)"),
        (0x1A8, GOTPCREL, "time_add", TIME_ADD, "time of day add (contract)"),
        (0x213, GOTPCREL, "date_add", DATE_ADD, "date add (contract)"),
        (0x236, PC32, ".rodata", MAX_TIME, "latest representable time"),
        (0x25C, PLT32, "entry", 0x3CCFA20, "maturity entry (contract)"),
        (0x264, PLT32, "or_default", 0x3F16920, "maturity row (contract)"),
        (0x279, GOTPCREL, "grow_one", 0x64E6140, "grow the row list, 0x43bbe20 (contract)"),
        (0x2CB, PC32, ".rodata", INDEX_TEXT, "panic text"),
        (0x2D2, PC32, ".data.rel.ro", INDEX_AT, "panic location, l1_map/entry.rs:60:13"),
        (0x2DD, GOTPCREL, "expect_failed", 0x64DF770, "panic")]),
    "lock_account": (0x3C3F420, 0x3C3F599, [
        (0x27, PC32, ".LCPI", LOCK_DELAYS, "lock durations"),
        (0x40, GOTPCREL, "secs_f64", SECS, "seconds to duration (contract)"),
        (0x9D, GOTPCREL, "time_add", TIME_ADD, "time of day add (contract)"),
        (0x108, GOTPCREL, "date_add", DATE_ADD, "date add (contract)"),
        (0x12B, PC32, ".rodata", MAX_TIME, "latest representable time"),
        (0x154, PLT32, "entry", 0x3CD7640, "account entry (contract)"),
        (0x15C, PLT32, "or_default", 0x3F166D0, "account row (contract)")]),
}
# Compiler data that must equal the node's: function, relocation offset, bytes.
# The panic location is ours, so only the node's side of it is checked.
CONSTANTS = {("enqueue", 0x132): 16, ("enqueue", 0x236): 12, ("enqueue", 0x2CB): 20,
             ("lock_account", 0x27): 16, ("lock_account", 0x12B): 12}
# Source edits that must stop the function, or its data, from matching.
base.SOURCE_CONTROLS = [
    ("validate_profile", "SignerIsUser = 0x137", "SignerIsUser = 0x136"),
    ("validate_profile", "DuplicateIp = 0x133", "DuplicateIp = 0x132"),
    ("validate_profile", "DuplicateSigner = 0x134", "DuplicateSigner = 0x135"),
    ("validate_profile", "            if other == *user {\n                continue;\n            }\n", ""),
    ("validate_profile", "other != { profile.signer } && *user != { row.signer }", "other != { profile.signer }"),
    ("validate_profile", "            ensure(row.ip != profile.ip, UserError::DuplicateIp)?;\n", ""),
    ("validate_profile", "ensure(!self.signers.contains_key", "ensure(self.signers.contains_key"),
    ("enqueue", "if pending.count > 4 {", "if pending.count > 5 {"),
    ("enqueue", "|total| balance < total", "|total| balance <= total"),
    ("enqueue", "if balance < wei {", "if balance <= wei {"),
    ("enqueue", "ok_or(UserError::Overflow)", "ok_or(UserError::InsufficientBalance)"),
    ("enqueue", "pending.count.saturating_add(1)", "pending.count.wrapping_add(1)"),
    ("enqueue", "_ => 604800.0,", "_ => 604801.0,"),
    ("enqueue", "262_142 << 13", "262_141 << 13"),
    ("lock_account", "if options.lock {", "if !options.lock {"),
    ("lock_account", "_ => 31_557_600.0,", "_ => 31_536_000.0,"),
    ("lock_account", "1 | 2 => 300.0,\n            _ => 31", "1 => 300.0,\n            _ => 31"),
    ("lock_account", "secs: 86399", "secs: 86398"),
]


def constant(item, name, size):
    """Bytes of a compiler symbol or section symbol in its object, empty if it has none."""
    if name in item.names:
        section, at = item.names.index(name), 0
    else:
        section, at = next(((s[2], s[3]) for s in item.symbols if s[0] == name and s[2]), (None, 0))
        if section is None:
            return b""
    return item.body(item.heads[section])[at:at + size]


def build(source):
    """Each function with its relocations and the constants it reads."""
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        (folder / "probe.rs").write_text(source, encoding="utf-8")
        subprocess.run(["rustc", "+1.95.0", *base.FLAGS, "probe.rs", "-o", "lib.so"], cwd=folder,
                       check=True, capture_output=True, text=True)
        objects = [base.Object(p.read_bytes()) for p in sorted(folder.glob("lib.p.*.rcgu.o"))
                   if "no-opt" not in p.name]
    found = {}
    for name in base.FUNCTIONS:
        hits = [(o, s[0]) for o in objects for s in o.symbols
                if s[1] == 2 and s[2] and name in s[0] and "keep_" not in s[0]]
        require(len(hits) == 1, f"one definition of {name}")
        item, symbol = hits[0]
        code, relocations = item.function(symbol)
        data = {at: constant(item, label, CONSTANTS[name, at])
                for at, _, _, label in relocations if (name, at) in CONSTANTS}
        found[name] = code, relocations, data
    return found


def same_data(node, name, data):
    places = {offset: target for offset, _, _, target, _ in base.FUNCTIONS[name][2]}
    wanted = {at: size for (owner, at), size in CONSTANTS.items() if owner == name}
    return data.keys() == wanted.keys() and all(
        len(data[at]) == size and data[at] == node.read(places[at], size) for at, size in wanted.items())


_evaluate = base.evaluate


def evaluate(node, found):
    for name, (_, _, data) in found.items():
        require(same_data(node, name, data), f"{name} constants differ")
    return _evaluate(node, {name: row[:2] for name, row in found.items()})


def source_controls(node, source):
    for name, before, after in base.SOURCE_CONTROLS:
        require(source.count(before) == 1, f"control anchor {before!r}")
        code, relocations, data = build(source.replace(before, after))[name]
        start, end, _ = base.FUNCTIONS[name]
        masks = [dict(offset=at, width=4, kind=kind, addend=addend) for at, kind, addend, _ in relocations]
        same = len(code) == end - start and base.compare(
            code, node.read(start, end - start), masks)["relocation_qualified"]
        require(not (same and same_data(node, name, data)), f"source control survived: {name}: {after!r}")
    return len(base.SOURCE_CONTROLS)


base.build, base.evaluate, base.source_controls = build, evaluate, source_controls


def check_data(node):
    """Constants, panic location and pointer slots named by the plan."""
    require(struct.unpack("<2d", node.read(QUEUE_DELAYS, 16)) == (604800.0, 300.0), "withdrawal delays")
    require(struct.unpack("<2d", node.read(LOCK_DELAYS, 16)) == (31557600.0, 300.0), "lock durations")
    require(struct.unpack("<iII", node.read(MAX_TIME, 12)) ==
            (262142 << 13 | 365 << 4 | 14, 86399, 999999999), "latest time")
    require(node.read(INDEX_TEXT, 20) == b"Out of bounds access", "panic text")
    length, *place = struct.unpack("<QII", node.read(INDEX_AT + 8, 16))
    require(place == [60, 13], "location")
    require(node.read(node.relative(INDEX_AT), length) == b"base/src/l1_map/entry.rs", "file")
    for slot, function in SLOTS.items():
        require(node.relative(slot) == function, f"slot {slot:#x}")


if __name__ == "__main__":
    _node = base.Node()
    batch_4.check_slots(_node)
    check_data(_node)
    base.main()
