#!/usr/bin/env python3
"""Rebuild probe.rs and compare four complete #115 staking functions.

Uses the verifiers of batches 1 to 4 with this packet's functions and controls.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_identity_batch_4", HERE.parent / "RE-008-node115-staking-identity-batch-4/verify.py")
batch_4 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(batch_4)
base = batch_4.base
require = base.require

PC32, PLT32, GOTPCREL = 2, base.PLT32, base.GOTPCREL
batch_4.OPCODES[PC32] = [b"\x48\x8d\x15", b"\x48\x8d\x3d", b"\x4c\x8d\x3d"]  # lea rdx, rdi, r15
SDALLOCX, PANIC, CLEANUP, RESUME = base.SDALLOCX_SLOT, 0x64DF730, 0x64DF4C0, 0x63F0A50
QUORUM_AT, SUM_AT, ASSERT_AT, ASSERT_TEXT = 0x6468CB0, 0x6468C80, 0x6468C98, 0x79DB30

base.HERE = HERE
base.FUNCTIONS = {
    "delegated_wei": (0x4221A90, 0x4221C9B, [
        (0x3C, GOTPCREL, "memcmp", batch_4.MEMCMP, "memcmp, user lookup"),
        (0xE2, PLT32, "search", 0x4551930, "ring search, users (contract)"),
        (0x1ED, PLT32, "checked_sum", 0x434F410, "checked_sum below")]),
    "checked_sum": (0x434F410, 0x434F57B, [
        (0xD4, PLT32, "tree_step", 0x37C3960, "B-tree iterator step (contract)")]),
    "has_quorum": (0x36C7F70, 0x36C8424, [
        (0xC3, PLT32, "search", 0x4551810, "ring search, epochs (contract)"),
        (0x140, PLT32, "drop_error", 0x36DAE30, "error drop (contract)"),
        (0x1EA, PLT32, "FromIterator", 0x3BCB550, "collect stakes (contract)"),
        (0x363, PC32, ".data.rel.ro", QUORUM_AT, "caller location, staking.rs:185:9"),
        (0x375, PLT32, "exceeds_threshold", 0x422E0F0, "threshold comparison (contract)"),
        (0x3DD, GOTPCREL, "sdallocx", SDALLOCX, "release the stake ring"),
        (0x3FF, GOTPCREL, "sdallocx", SDALLOCX, "release the empty stake ring"),
        (0x437, PLT32, "dying_next", 0x39077C0, "release the stake tree"),
        (0x487, PLT32, "dying_next", 0x39077C0, "release the empty stake tree"),
        (0x4A2, PLT32, "drop_in_place", 0x36CFF90, "drop stakes while unwinding"),
        (0x4AA, PLT32, "_Unwind_Resume", RESUME, "resume unwinding"),
        (0x4B0, GOTPCREL, "panic_in_cleanup", CLEANUP, "panic in cleanup")]),
    "epoch_profiles": (0x36C7B30, 0x36C7F6D, [
        (0xAF, PLT32, "search", 0x4551810, "ring search, epochs (contract)"),
        (0x1D9, PC32, ".data.rel.ro", SUM_AT, "caller location, staking.rs:239:36"),
        (0x256, PLT32, "tree_step", 0x37C5530, "B-tree iterator step (contract)"),
        (0x37A, PLT32, "saturating_sum", 0x4351DE0, "saturating sum, batch 1 (contract)"),
        (0x3B5, PLT32, "insert", 0x3901070, "BTreeSet insert"),
        (0x408, PC32, ".rodata", ASSERT_TEXT, "assertion text"),
        (0x40F, PC32, ".data.rel.ro", ASSERT_AT, "assertion location, staking.rs:243:17"),
        (0x41A, GOTPCREL, "panicking5panic", PANIC, "core panic"),
        (0x42B, PLT32, "BTreeMap", 0x3934540, "drop profiles while unwinding"),
        (0x433, PLT32, "_Unwind_Resume", RESUME, "resume unwinding"),
        (0x439, GOTPCREL, "panic_in_cleanup", CLEANUP, "panic in cleanup")]),
}
# Source edits that must stop the named function from matching.
base.SOURCE_CONTROLS = [
    ("delegated_wei", "checked_sum(rows.values())).unwrap_or(0)", "checked_sum(rows.values())).unwrap_or(1)"),
    ("delegated_wei", "locked_until: [u32; 3]", "locked_until: [u32; 5]"),
    ("checked_sum", "total.checked_add(wei?)", "Some(total.wrapping_add(wei?))"),
    ("checked_sum", "try_fold(0u64,", "try_fold(1u64,"),
    ("has_quorum", "    if is_empty(&stakes) {", "    if !is_empty(&stakes) {"),
    ("has_quorum", "    NoSnapshot = 0x9b,", "    NoSnapshot = 0x9c,"),
    ("has_quorum", "    stakes: L1Map<Address, u64>,\n    signer", "    head: u64,\n    stakes: L1Map<Address, u64>,\n    signer"),
    ("has_quorum", "tail: [u64; 2]", "tail: [u64; 3]"),
    ("epoch_profiles", "NoSnapshot(Option<u64>) = 0x9b", "NoSnapshot(Option<u64>) = 0x9c"),
    ("epoch_profiles", "        assert!(profiles.insert(validator_profile));", "        profiles.insert(validator_profile);"),
    ("epoch_profiles", "assert!(profiles.insert(validator_profile))", "assert!(!profiles.insert(validator_profile))"),
    ("epoch_profiles", "let signer = validator.signer;", "let signer = validator.other;"),
    ("epoch_profiles", "Profiles { rows: profiles, epoch })", "Profiles { rows: profiles, epoch: 0 })"),
]


def check_data(node):
    """Source locations, assertion text and dynamic slots named by the plan."""
    for address, line, column in ((QUORUM_AT, 185, 9), (SUM_AT, 239, 36), (ASSERT_AT, 243, 17)):
        length, *place = struct.unpack("<QII", node.read(address + 8, 16))
        require(place == [line, column], f"location {address:#x}")
        require(node.read(node.relative(address), length) == b"l1/src/staking.rs", f"file {address:#x}")
    text = b"assertion failed: profiles.insert(validator_profile)"
    require(node.read(ASSERT_TEXT, len(text)) == text, "assertion text")
    require(node.relative(PANIC) == 0x1680E60 and node.relative(CLEANUP) == 0x1680CAB, "panic slots")


if __name__ == "__main__":
    _node = base.Node()
    batch_4.check_slots(_node)
    check_data(_node)
    base.main()
