#!/usr/bin/env python3
"""Rebuild probe.rs and compare the complete #115 delegate function.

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
batch_4.OPCODES[PC32] = [b"\x48\x8d\x35", b"\x48\x8d\x05", b"\x4c\x8d\x25",  # lea rsi, rax, r12
                         b"\x48\x8d\x3d", b"\x48\x8d\x15"]  # lea rdi, rdx
SECS, TIME_ADD, DATE_ADD, MAX_TIME = batch_10.SECS, batch_10.TIME_ADD, batch_10.DATE_ADD, batch_10.MAX_TIME
REPORT, PANIC, INDEX_TEXT = 0x64E4EA8, 0x64DF770, batch_10.INDEX_TEXT
MINUS_AT, PLUS_AT, INDEX_AT, LOCKUPS = 0x6487478, 0x6487460, 0x647DC88, 0x4578A0
SLOTS = {REPORT: 0x4524E40, SECS: 0x15ED960, TIME_ADD: 0x162A9A0, DATE_ADD: 0x16290D0, PANIC: 0x1680BD0}

NAME = "delegate"
base.HERE = HERE


def time_add(at_secs, at_time, at_date, at_max):
    return [(at_secs, GOTPCREL, "secs_f64", SECS, "seconds to duration (contract)"),
            (at_time, GOTPCREL, "time_add", TIME_ADD, "time of day add (contract)"),
            (at_date, GOTPCREL, "date_add", DATE_ADD, "date add (contract)"),
            (at_max, PC32, ".rodata", MAX_TIME, "latest representable time")]


def overflow(at_place, at_call, place, role):
    return [(at_place, PC32, ".data.rel.ro", place, role),
            (at_call, GOTPCREL, "report", REPORT, "overflow report, 0x4524e40 (contract)")]


PLUS = "report location, qtys/mod.rs:835"
base.FUNCTIONS = {
    NAME: (0x4221F40, 0x4222753, [
        (0x93, PLT32, "or_default", 0x3F166D0, "account row (contract)"),
        *overflow(0xB0, 0xBA, MINUS_AT, "report location, qtys/impl_wei.rs:6"),
        (0xC8, PC32, ".Lswitch.table", LOCKUPS, "lockups by chain"),
        (0x106, PLT32, "entry", 0x3CD4220, "user entry (contract)"),
        (0x10E, PLT32, "or_default", 0x3F15960, "user row (contract)"),
        (0x135, PLT32, "entry", 0x3CC7C40, "delegation entry (contract)"),
        *time_add(0x1FA, 0x257, 0x2C5, 0x2EB),
        (0x36B, PLT32, "insert_entry", 0x3708BB0, "B-tree insert, delegation"),
        *overflow(0x3D5, 0x3DD, PLUS_AT, PLUS),
        *time_add(0x425, 0x482, 0x4F0, 0x516),
        (0x58C, PLT32, "insert_mut", 0x45466B0, "ring insert, delegation"),
        (0x5B6, PLT32, "entry", 0x3CCE6E0, "validator entry (contract)"),
        (0x5BE, PLT32, "or_default", 0x3F14A50, "validator row (contract)"),
        (0x5EA, PLT32, "entry", 0x3CCD210, "delegator entry (contract)"),
        (0x6B4, PLT32, "insert_entry", 0x370A030, "B-tree insert, delegator"),
        (0x77C, PLT32, "insert_mut", 0x4547890, "ring insert, delegator"),
        *overflow(0x7AD, 0x7B8, PLUS_AT, PLUS),
        (0x7D5, PC32, ".rodata", INDEX_TEXT, "panic text"),
        (0x7DC, PC32, ".data.rel.ro", INDEX_AT, "panic location, l1_map/entry.rs:64:17"),
        (0x7E7, GOTPCREL, "expect_failed", PANIC, "panic"),
        *overflow(0x7EE, 0x7F9, PLUS_AT, PLUS)]),
}
# Compiler data that must equal the node's. A report location is an unrelocated
# file pointer (zero in both), the file length and the line.
batch_10.CONSTANTS.clear()
batch_10.CONSTANTS.update({(NAME, at): size for at, size in {
    0xB0: 20, 0xC8: 32, 0x2EB: 12, 0x3D5: 20, 0x516: 12, 0x7AD: 20, 0x7D5: 20, 0x7EE: 20}.items()})
# Source edits that must stop the function, or its data, from matching.
base.SOURCE_CONTROLS = [(NAME, before, after) for before, after in [
    ("if balance < wei {", "if balance <= wei {"),
    ("Insufficient = 0x10b", "Insufficient = 0x10c"),
    ("Chain::Mainnet => 86400.0", "Chain::Mainnet => 86401.0"),
    ("Chain::Sandbox => 120.0", "Chain::Sandbox => 300.0"),
    ("let locked_until = if keep_lock { *now }", "let locked_until = if !keep_lock { *now }"),
    ("                    row.locked_until\n                } else", "                    *now\n                } else"),
    ("if epoch != row.epoch {", "if epoch > row.epoch {"),
    ("row.epoch_min = row.wei;", "row.epoch_min = wei;"),
    ("epoch_min: Wei(0),", "epoch_min: wei,"),
    ("account.wei = account.wei.minus(wei);", "account.wei = account.wei.plus(wei);"),
    ("delegated.total = delegated.total.plus(wei);", "delegated.total = wei;"),
    ("    locked_until: Moment,\n    wei: Wei,\n", "    wei: Wei,\n    locked_until: Moment,\n"),
    ("line: 835", "line: 836"),
    ("pub fn insert_entry(", "#[inline]\n        pub fn insert_entry("),
]]


def check_data(node):
    """Constants, source locations and pointer slots named by the plan."""
    require(struct.unpack("<4d", node.read(LOCKUPS, 32)) == (604800.0, 120.0, 120.0, 86400.0), "lockups")
    require(node.read(INDEX_TEXT, 20) == b"Out of bounds access", "panic text")
    for at, file, line in ((MINUS_AT, b"l1/src/qtys/impl_wei.rs", 6), (PLUS_AT, b"l1/src/qtys/mod.rs", 835)):
        length, found = struct.unpack("<QI", node.read(at + 8, 12))
        require(found == line and node.read(node.relative(at), length) == file, f"report location {at:#x}")
    length, *place = struct.unpack("<QII", node.read(INDEX_AT + 8, 16))
    require(place == [64, 17], "panic location")
    require(node.read(node.relative(INDEX_AT), length) == b"base/src/l1_map/entry.rs", "panic file")
    for slot, function in SLOTS.items():
        require(node.relative(slot) == function, f"slot {slot:#x}")


if __name__ == "__main__":
    check_data(base.Node())
    base.main()
