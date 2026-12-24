#!/usr/bin/env python3
"""Rebuild history.rs and compare the complete #115 stake history lookup.

Uses the verifier of RE-008-node115-staking-lock-and-debit-identity.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_lock_and_debit", HERE.parent / "RE-008-node115-staking-lock-and-debit-identity/verify.py")
v = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v)
PC32, PLT32, GOTPCREL = v.PC32, v.PLT32, v.GOTPCREL

NAVIGATE = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs"
INDEX = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/slice/index.rs"
# Panic locations named by the plan: file, line, column.
PLACES = {0x646EC08: (NAVIGATE, 94, 52), 0x646EC20: (NAVIGATE, 95, 51), 0x6484F70: (INDEX, 1020, 51)}
SLOTS = {0x64DF830: 0x1680C10, 0x64DF570: 0x16817E0}

v.HERE = HERE
v.UNITS = {"history.rs": 4}
v.OPCODES = {PLT32: [b"\xe8"], GOTPCREL: [b"\xff\x15"], PC32: [b"\x48\x8d\x3d", b"\x48\x8d\x0d"]}
v.FUNCTIONS = {
    "history_row": ("history.rs", "history_row", 0x3BE6F50, 0x3BE71FC, [
        (0x66, PLT32, "find_leaf_edges_spanning_range", 0x35C1A40, "tree range search"),
        (0x92, PC32, "anon.", 0x646EC08, "panic location, navigate.rs:94:52"),
        (0x98, GOTPCREL, "unwrap_failed", 0x64DF830, "panic"),
        (0x1C2, PC32, "anon.", 0x646EC20, "panic location, navigate.rs:95:51"),
        (0x1C8, GOTPCREL, "unwrap_failed", 0x64DF830, "panic"),
        (0x284, PC32, "anon.", 0x6484F70, "panic location, slice/index.rs:1020:51"),
        (0x28C, GOTPCREL, "slice_index_fail", 0x64DF570, "panic")]),
}
v.CALLEES = {("history_row", 0x66): 472}
v.SOURCE_CONTROLS = [("history_row", a, b) for a, b in [
    ("anchor + 2000", "anchor + 2001"),
    ("now - 200", "now - 201"),
    ("row.0 <= last", "row.0 < last"),
    ("Round(now) < anchor", "Round(now) <= anchor"),
    ("self.0.overflowing_add(n)", "(self.0.saturating_add(n), false)"),
    ("rows: l1_map::L1Map<u64, [u64; 9]>,\n    anchor: u64,",
     "rows: l1_map::L1Map<u64, [u64; 9]>,\n    pad: [u64; 40],\n    anchor: u64,"),
]]


def check_data(node):
    for at, (path, line, column) in PLACES.items():
        length, *place = struct.unpack("<QII", node.read(at + 8, 16))
        v.require(place == [line, column] and node.read(node.relative(at), length) == path, f"location {at:#x}")
    for slot, target in SLOTS.items():
        v.require(node.relative(slot) == target, f"slot {slot:#x}")


if __name__ == "__main__":
    check_data(v.base.Node())
    v.main()
