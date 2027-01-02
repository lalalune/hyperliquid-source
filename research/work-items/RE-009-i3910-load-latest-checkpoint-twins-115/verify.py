#!/usr/bin/env python3
"""RE-009 #3910: Offline #115 emulation and parity closure for the
load-latest-checkpoint / exact-height checkpoint discovery twins:
  - Twin A: 0x25d3f20..0x25d4cab (3,467 B, 762 decoded insns, 9 distinct direct callees)
  - Twin B: 0x59ffa30..0x5a007bb (3,467 B, 762 decoded insns, 9 distinct direct callees)

Never executes the captured ELF binary; reads and interprets pinned #115 bytes
offline via tools/x86_115.py.

Usage:
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu \
      research/work-items/RE-009-i3910-load-latest-checkpoint-twins-115/verify.py --check
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu \
      research/work-items/RE-009-i3910-load-latest-checkpoint-twins-115/verify.py --write
"""

if not __debug__:
    raise SystemExit("verify.py requires assertions enabled (do not run with python3 -O)")

import argparse
import hashlib
import json
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# Primary target twin FDEs and related standalone #115 FDEs.
FN_TWIN_A = 0x25D3F20
FN_TWIN_B = 0x59FFA30
FN_EXACT_4468C20 = 0x4468C20
FN_SCAN_4468E30 = 0x4468E30

# Shared native companions executed directly during emulation.
FN_MARKER_PATH = 0x1696B90
FN_DB_HOME_FMT_INNER = 0x1696D50
FN_STR_FMT_15EB = 0x15EBBA0
FN_STRING_FMT_155C = 0x155C6E0
FN_LIMITED_WRITE_STR = 0x14CD3B0

# Twin A / Twin B monomorphized native companion FDEs.
FN_A_FMT_HOME = 0x25EB3B0
FN_B_FMT_HOME = 0x5A2EDC0
FN_A_FMT_STR = 0x2506030
FN_B_FMT_STR = 0x59DBFB0
FN_A_FMT_LIMITED = 0x2600610
FN_B_FMT_LIMITED = 0x582A220
FN_A_FMT_CAND = 0x24A7C50
FN_B_FMT_CAND = 0x5616320
FN_A_FMT_VEC1 = 0x2320550
FN_B_FMT_VEC1 = 0x5B3E950
FN_A_FMT_VEC2 = 0x23203C0
FN_B_FMT_VEC2 = 0x5B3E7B0
FN_A_FMT_BTREE = 0x23377F0
FN_B_FMT_BTREE = 0x5431B10
FN_A_RSPLIT = 0x25FA9C0
FN_B_RSPLIT = 0x5A5D060

# Direct-call companion FDEs anchored statically (and stubbed cleanly at ABI boundaries).
FN_A_BTREE_CLONE = 0x245FF70
FN_B_BTREE_CLONE = 0x5223620
FN_A_ANYHOW_MSG = 0x2A02000
FN_B_ANYHOW_MSG = 0x4ECE230
FN_A_BTREE_DRAIN = 0x24495B0
FN_B_BTREE_DRAIN = 0x51DED00
FN_A_DROP_COMPLETED = 0x25F8FD0
FN_B_DROP_COMPLETED = 0x5A3CE60
FN_A_DROP_PATHS = 0x25FA380
FN_B_DROP_PATHS = 0x5A51480
FN_A_DROP_BTREE = 0x2472D50
FN_B_DROP_BTREE = 0x524EBC0

EXACT_FDES = {
    FN_TWIN_A: (0x25D3F20, 0x25D4CAB, "load_checkpoint_twin_a"),
    FN_TWIN_B: (0x59FFA30, 0x5A007BB, "load_checkpoint_twin_b"),
    FN_EXACT_4468C20: (0x4468C20, 0x4468E26, "exact_select_4468c20"),
    FN_SCAN_4468E30: (0x4468E30, 0x44699C0, "scan_checkpoints_4468e30"),
    FN_MARKER_PATH: (0x1696B90, 0x1696D23, "checkpoint_complete_marker_path"),
    FN_DB_HOME_FMT_INNER: (0x1696D50, 0x1696D67, "db_home_display_inner"),
    FN_STR_FMT_15EB: (0x15EBBA0, 0x15EBBB3, "str_display_15ebba0"),
    FN_STRING_FMT_155C: (0x155C6E0, 0x155C6F4, "string_display_155c6e0"),
    FN_LIMITED_WRITE_STR: (0x14CD3B0, 0x14CD3F9, "limited_writer_write_str"),
    FN_A_FMT_HOME: (0x25EB3B0, 0x25EB3ED, "twin_a_home_display"),
    FN_B_FMT_HOME: (0x5A2EDC0, 0x5A2EDFD, "twin_b_home_display"),
    FN_A_FMT_STR: (0x2506030, 0x2506044, "twin_a_string_display"),
    FN_B_FMT_STR: (0x59DBFB0, 0x59DBFC4, "twin_b_string_display"),
    FN_A_FMT_LIMITED: (0x2600610, 0x2600688, "twin_a_limited_display"),
    FN_B_FMT_LIMITED: (0x582A220, 0x582A298, "twin_b_limited_display"),
    FN_A_FMT_CAND: (0x24A7C50, 0x24A7C63, "twin_a_str_ref_display"),
    FN_B_FMT_CAND: (0x5616320, 0x5616333, "twin_b_str_ref_display"),
    FN_A_FMT_VEC1: (0x2320550, 0x232061D, "twin_a_vec_string_debug"),
    FN_B_FMT_VEC1: (0x5B3E950, 0x5B3EA1D, "twin_b_vec_string_debug"),
    FN_A_FMT_VEC2: (0x23203C0, 0x232048D, "twin_a_vec_ref_string_debug"),
    FN_B_FMT_VEC2: (0x5B3E7B0, 0x5B3E87D, "twin_b_vec_ref_string_debug"),
    FN_A_FMT_BTREE: (0x23377F0, 0x23378A5, "twin_a_btreeset_debug"),
    FN_B_FMT_BTREE: (0x5431B10, 0x5431BC5, "twin_b_btreeset_debug"),
    FN_A_RSPLIT: (0x25FA9C0, 0x25FABB1, "twin_a_rsplit_next"),
    FN_B_RSPLIT: (0x5A5D060, 0x5A5D251, "twin_b_rsplit_next"),
    FN_A_BTREE_CLONE: (0x245FF70, 0x2460425, "twin_a_btreeset_clone"),
    FN_B_BTREE_CLONE: (0x5223620, 0x5223AD5, "twin_b_btreeset_clone"),
    FN_A_ANYHOW_MSG: (0x2A02000, 0x2A0206E, "twin_a_anyhow_msg"),
    FN_B_ANYHOW_MSG: (0x4ECE230, 0x4ECE29E, "twin_b_anyhow_msg"),
    FN_A_BTREE_DRAIN: (0x24495B0, 0x244995A, "twin_a_btree_drain_next"),
    FN_B_BTREE_DRAIN: (0x51DED00, 0x51DF0AA, "twin_b_btree_drain_next"),
    FN_A_DROP_COMPLETED: (0x25F8FD0, 0x25F9048, "twin_a_drop_completed"),
    FN_B_DROP_COMPLETED: (0x5A3CE60, 0x5A3CED8, "twin_b_drop_completed"),
    FN_A_DROP_PATHS: (0x25FA380, 0x25FA3FC, "twin_a_drop_paths"),
    FN_B_DROP_PATHS: (0x5A51480, 0x5A514FC, "twin_b_drop_paths"),
    FN_A_DROP_BTREE: (0x2472D50, 0x2472E14, "twin_a_drop_btree"),
    FN_B_DROP_BTREE: (0x524EBC0, 0x524EC84, "twin_b_drop_btree"),
}

# Functions executed natively inside Machine.
REAL_EXECUTED = frozenset({
    FN_TWIN_A,
    FN_TWIN_B,
    FN_MARKER_PATH,
    FN_DB_HOME_FMT_INNER,
    FN_STR_FMT_15EB,
    FN_STRING_FMT_155C,
    FN_LIMITED_WRITE_STR,
    FN_A_FMT_HOME,
    FN_B_FMT_HOME,
    FN_A_FMT_STR,
    FN_B_FMT_STR,
    FN_A_FMT_LIMITED,
    FN_B_FMT_LIMITED,
    FN_A_FMT_CAND,
    FN_B_FMT_CAND,
    FN_A_FMT_VEC1,
    FN_B_FMT_VEC1,
    FN_A_FMT_VEC2,
    FN_B_FMT_VEC2,
    FN_A_FMT_BTREE,
    FN_B_FMT_BTREE,
    FN_A_RSPLIT,
    FN_B_RSPLIT,
})

# Pinned GOT / RELATIVE slots referenced by Twin A, Twin B, and executed native companions.
SLOT_ALLOC = 0x64DF480
SLOT_HANDLE_OOM = 0x64DF498
SLOT_DEALLOC = 0x64DF4A0
SLOT_ABORT_UNWIND = 0x64DF4C0
SLOT_MEMCPY = 0x64DF508
SLOT_TO_UPPER = 0x64DF678
SLOT_UNWRAP_FAILED = 0x64DF6A0
SLOT_FMT_FORMAT = 0x64DF6E8
SLOT_FMT_WRITE = 0x64DF6F0
SLOT_FMT_PAD = 0x64DF720
SLOT_EXPECT_FAILED = 0x64DF830
SLOT_CALL_ONCE = 0x64DF9F0
SLOT_BCMP = 0x64DF9F8
SLOT_DEBUG_LIST_ENTRY = 0x64DFA40
SLOT_FMT_ARGS = 0x64E0120
SLOT_IS_DIR = 0x64E0928
SLOT_IS_FILE = 0x64E0950
SLOT_DIRS_IN_DIR = 0x64E0968
SLOT_NUMERIC_PATHS = 0x64E1208
SLOT_MEMRCHR = 0x64E12A0
SLOT_GROW_REJECTED = 0x64E2180
SLOT_GROW_COMPLETED = 0x64E5FA0

# Shared Once static gate & closure.
ONCE_CLOSURE_SLOT = 0x64F01C0
ONCE_GATE_VA = 0x64F01D8
ONCE_VTABLE_VA = 0x63FE250
ONCE_LOC_VA = 0x63FE278

RELATIVE_SLOTS = {
    SLOT_ALLOC: 0x6355830,
    SLOT_HANDLE_OOM: 0x141E264,
    SLOT_DEALLOC: 0x635DE30,
    SLOT_ABORT_UNWIND: 0x1680CAB,
    SLOT_TO_UPPER: 0x141D8F0,
    SLOT_UNWRAP_FAILED: 0x1680C30,
    SLOT_FMT_FORMAT: 0x141E3A0,
    SLOT_FMT_WRITE: 0x1680500,
    SLOT_FMT_PAD: 0x167FA70,
    SLOT_EXPECT_FAILED: 0x1680C10,
    SLOT_CALL_ONCE: 0x5C87D50,
    SLOT_DEBUG_LIST_ENTRY: 0x167E150,
    SLOT_FMT_ARGS: 0x1688720,
    SLOT_IS_DIR: 0x1500A60,
    SLOT_IS_FILE: 0x1500D20,
    SLOT_DIRS_IN_DIR: 0x1501290,
    SLOT_NUMERIC_PATHS: 0x15623E0,
    SLOT_MEMRCHR: 0x1681990,
    SLOT_GROW_REJECTED: 0x16A0650,
    SLOT_GROW_COMPLETED: 0x43BBE20,
    ONCE_CLOSURE_SLOT: 0x1568DE0,
    0x6408C50: 0x4595C0,  # RocksDbShard::Exchange name ptr
    0x6408C58: 0x47B428,  # RocksDbShard::Rpc name ptr
    0x6408C60: 0x459A58,  # RocksDbShard::EvmState name ptr
    0x64338A0: 0x14CD3B0,  # Twin A LimitedWriter::write_str vtable slot (+0x18)
    0x64B0ED8: 0x14CD3B0,  # Twin B LimitedWriter::write_str vtable slot (+0x18)
}

GLOB_DAT_SLOTS = {
    SLOT_MEMCPY: "memcpy",
    SLOT_BCMP: "bcmp",
}

PINNED_RODATA = {
    0x434739: b"\xc0\x0b/checkpoint\x00",
    0x433A07: b"$checkpoint outer dir does not exist \xc0\x00",
    0x43B857: b"\xc0\x00",
    0x44BB44: b"\xc0\x14/CHECKPOINT_COMPLETE\x00",
    0x436987: b"+unable to load any current checkpoint from \xc0\x01 \xc0\x00",
    0x435937: b"\x18no checkpoints to load: \xc0\x00",
    0x442EAC: b"\xc0\x15/CHECKPOINT_COMPLETE_\xc0\x00",
    0x4595C0: b"Exchange",
    0x47B428: b"Rpc",
    0x459A58: b"EvmState",
    0x5F2605: b"[...]",
    0x9365E2: b"[...]",
    0x46EADC: b"[",
    0x46E84E: b"]",
    0x46EADB: b"{",
    0x46E84C: b"}",
}

PINNED_LOCATIONS = {
    0x6432DB8: ("db/src/db_home.rs", 21, 24),
    0x64B7E78: ("db/src/db_home.rs", 21, 24),
    0x648B948: ("db/src/db_home.rs", 21, 24),
    0x64304C0: ("library/alloc/src/collections/btree/map.rs", 306, 46),
    0x64A3EB8: ("library/alloc/src/collections/btree/map.rs", 306, 46),
    ONCE_LOC_VA: ("library/std/src/sync/once.rs", 219, 20),
}

# Synthetic addresses for vtable callbacks and GLOB_DAT externs.
SYNTH_FMT_VTABLE = 0x7700001000
SYNTH_FMT_WRITE_STR = 0x7700001040
SYNTH_ERR_DROP_VTABLE = 0x7700002000
SYNTH_ERR_DROP_FN = 0x7700002040
SYNTH_MEMCPY = 0x7700003000
SYNTH_BCMP = 0x7700003010

# Return-address offsets (relative to twin start) of the 5 call_once slow paths.
ONCE_SITE_OFFSETS = {
    0xC1C: "entry",
    0x61D: "reject1",
    0x660: "reject2",
    0xCB1: "nonempty",
    0xC5C: "err_return",
}

# Surgical ELF mutants:
#   (kind, patch_va, old_byte, new_byte, anchor_va, expected_hex, desc)
# Every .text mutant is verified against GNU objdump -d -Mintel --insn-width=16,
# and EVERY mutant MUST be killed purely semantically (fault_kills == 0).
TWIN_TEXT_MUTANT_SPECS = [
    # (rel_insn_off, rel_patch_off, old_b, new_b, expected_hex, label)
    (0x024, 0x025, 0x85, 0x84, "0f85b70b0000", "entry_once_jne_to_je"),
    (0x07D, 0x07D, 0x74, 0x75, "746f", "outer_is_dir_je_to_jne"),
    (0x177, 0x178, 0x85, 0x84, "0f85a70a0000", "err_return_once_jne_to_je"),
    (0x203, 0x204, 0x84, 0x85, "0f8479060000", "empty_paths_je_to_jne"),
    (0x217, 0x217, 0x74, 0xEB, "746c", "reverse_paths_skip_always"),
    (0x379, 0x37B, 0x2B, 0x2C, "83fe2b", "parse_len1_plus_guard"),
    (0x395, 0x398, 0x2B, 0x2D, "4080fe2b", "parse_leading_plus_strip"),
    (0x3AB, 0x3AE, 0x11, 0x15, "4883ff11", "parse_long_digit_threshold_17_to_21"),
    (0x3D7, 0x3D9, 0x09, 0x08, "83fe09", "parse_short_digit_upper_9_to_8"),
    (0x438, 0x43A, 0x09, 0x08, "83ff09", "parse_long_digit_upper_9_to_8"),
    (0x446, 0x446, 0x74, 0xEB, "74c1", "parse_long_add_carry_ignored"),
    (0x4AE, 0x4AE, 0x74, 0xEB, "7417", "global_marker_short_circuit_disabled"),
    (0x4F1, 0x4F2, 0x02, 0x00, "be02000000", "evm_marker_shard_2_to_0"),
    (0x533, 0x533, 0x74, 0xEB, "7469", "evm_marker_accept_disabled"),
    (0x5A6, 0x5A6, 0x75, 0x74, "7534", "reject_once1_jne_to_je"),
    (0x5B0, 0x5B0, 0x75, 0x74, "756d", "reject_once2_jne_to_je"),
    (0x678, 0x679, 0x85, 0x84, "0f85f2050000", "nonempty_once_jne_to_je"),
    (0xAB3, 0xAB3, 0x74, 0x75, "74cb", "exact_height_match_je_to_jne"),
]

ELF_MUTANTS: list[tuple[str, int, int, int, int, str, str]] = []
for _twin_tag, _base in (("twinA", FN_TWIN_A), ("twinB", FN_TWIN_B)):
    for _ioff, _poff, _ob, _nb, _hex, _lbl in TWIN_TEXT_MUTANT_SPECS:
        ELF_MUTANTS.append(("text", _base + _poff, _ob, _nb, _base + _ioff, _hex, f"{_twin_tag}_{_lbl}"))

# Companion LimitedDisplay 10,000-byte budget & LimitedWriter::write_str UTF-8 boundary mutants.
ELF_MUTANTS.extend([
    ("text", 0x260061F, 0x27, 0x26, 0x2600619, "48c744241010270000", "twinA_limited_display_budget_10000_to_9744"),
    ("text", 0x582A22F, 0x27, 0x26, 0x582A229, "48c744241010270000", "twinB_limited_display_budget_10000_to_9744"),
    ("text", 0x14CD3D3, 0xBF, 0x7F, 0x14CD3D0, "803c0ebf", "limited_writer_utf8_boundary_bf_to_7f"),
    # .rodata template & suffix mutants
    ("rodata", 0x434745, ord("t"), ord("X"), 0x434739, "c00b2f636865636b706f696e7400", "rodata_checkpoint_subdir_suffix"),
    ("rodata", 0x433A2A, ord("t"), ord("X"), 0x433A07, b"$checkpoint outer dir does not exist \xc0\x00".hex(), "rodata_missing_outer_template"),
    ("rodata", 0x44BB59, ord("E"), ord("X"), 0x44BB44, b"\xc0\x14/CHECKPOINT_COMPLETE\x00".hex(), "rodata_global_marker_template"),
    ("rodata", 0x4369B1, ord("m"), ord("X"), 0x436987, b"+unable to load any current checkpoint from \xc0\x01 \xc0\x00".hex(), "rodata_no_complete_template"),
    ("rodata", 0x43594D, ord("d"), ord("X"), 0x435937, b"\x18no checkpoints to load: \xc0\x00".hex(), "rodata_no_heights_template"),
    ("rodata", 0x5F2608, ord("."), ord("X"), 0x5F2605, b"[...]".hex(), "rodata_twinA_truncation_suffix"),
    ("rodata", 0x9365E5, ord("."), ord("X"), 0x9365E2, b"[...]".hex(), "rodata_twinB_truncation_suffix"),
])

# Isolated Rust mutants across node115-db, node115-checkpoint-discovery, and node115-base.
# Each entry: (name, crate_rel_path_from_src, target, replacement)
RUST_MUTANTS = [
    (
        "db_home_checkpoint_subdir_drop_slash",
        "node115-db/src/db_home.rs",
        'Some(home) if !home.is_empty() => format!("{home}/checkpoint").into(),',
        'Some(home) if !home.is_empty() => format!("{home}checkpoint").into(),',
    ),
    (
        "db_home_find_checkpoint_at_wrong_height",
        "node115-db/src/db_home.rs",
        "            height,\n            crate::owned_db_home::OwnedDbDir::initialize_build_mode,\n        )",
        "            height.wrapping_add(1),\n            crate::owned_db_home::OwnedDbDir::initialize_build_mode,\n        )",
    ),
    (
        "checkpoint_home_base_suffix",
        "node115-db/src/db_home/checkpoint.rs",
        'format!("{self}/checkpoint")',
        'format!("{self}/checkpoints")',
    ),
    (
        "exact_select_ne_height",
        "node115-db/src/db_home/exact.rs",
        "Ok(rows) => rows.into_iter().find(|row| row.height == height),",
        "Ok(rows) => rows.into_iter().find(|row| row.height != height),",
    ),
    (
        "exact_select_take_first_ignoring_height",
        "node115-db/src/db_home/exact.rs",
        "Ok(rows) => rows.into_iter().find(|row| row.height == height),",
        "Ok(rows) => rows.into_iter().next(),",
    ),
    (
        "exact_select_ok_returns_none",
        "node115-db/src/db_home/exact.rs",
        "Ok(rows) => rows.into_iter().find(|row| row.height == height),",
        "Ok(_) => None,",
    ),
    (
        "discovery_outer_is_dir_inverted",
        "node115-checkpoint-discovery/src/lib.rs",
        "if !matches_kind::<true>(directory, initialize) {",
        "if matches_kind::<true>(directory, initialize) {",
    ),
    (
        "discovery_sort_ascending_instead_of_descending",
        "node115-checkpoint-discovery/src/lib.rs",
        "heights.sort_unstable_by(|a, b| b.cmp(a));",
        "heights.sort_unstable_by(|a, b| a.cmp(b));",
    ),
    (
        "discovery_global_marker_typo",
        "node115-checkpoint-discovery/src/lib.rs",
        'if matches_kind::<false>(&path.join("CHECKPOINT_COMPLETE"), &initialize)',
        'if matches_kind::<false>(&path.join("CHECKPOINT_COMPLETEX"), &initialize)',
    ),
    (
        "discovery_evm_marker_wrong_shard",
        "node115-checkpoint-discovery/src/lib.rs",
        '|| matches_kind::<false>(&path.join("CHECKPOINT_COMPLETE_EVMSTATE"), &initialize)',
        '|| matches_kind::<false>(&path.join("CHECKPOINT_COMPLETE_EXCHANGE"), &initialize)',
    ),
    (
        "discovery_reject_single_once_instead_of_two",
        "node115-checkpoint-discovery/src/lib.rs",
        "            initialize();\n            initialize();\n            rejected.push(name);",
        "            initialize();\n            rejected.push(name);",
    ),
    (
        "discovery_nonempty_once_inverted",
        "node115-checkpoint-discovery/src/lib.rs",
        "    if !completed.is_empty() {\n        // 0x4469471 skips this check for the two-vector diagnostic.\n        initialize();\n    }",
        "    if completed.is_empty() {\n        initialize();\n    }",
    ),
    (
        "discovery_no_complete_drop_rejected_list",
        "node115-checkpoint-discovery/src/lib.rs",
        '"unable to load any current checkpoint from {paths:?} {rejected:?}"',
        '"unable to load any current checkpoint from {paths:?}"',
    ),
    (
        "discovery_no_heights_error_prefix",
        "node115-checkpoint-discovery/src/lib.rs",
        'LimitedDisplay(format_args!("no checkpoints to load: {names:?}")).fmt(f)',
        'LimitedDisplay(format_args!("no checkpoints: {names:?}")).fmt(f)',
    ),
    (
        "discovery_predicate_accept_dir_as_marker_file",
        "node115-checkpoint-discovery/src/predicate.rs",
        "Ok(info) => info.is_file(),",
        "Ok(info) => info.is_file() || info.is_dir(),",
    ),
    (
        "limited_display_budget_9999",
        "node115-base/src/limited_display.rs",
        "        let mut writer = LimitedWriter {\n            out: f,\n            remaining: 10_000,\n        };\n        write!(writer, \"{}\", self.0)?;",
        "        let mut writer = LimitedWriter {\n            out: f,\n            remaining: 9_999,\n        };\n        write!(writer, \"{}\", self.0)?;",
    ),
]


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise x.EvidenceError(msg)


def raw_bytes(image: x.Image, va: int, count: int) -> bytes:
    off = image.offset(va)
    return bytes(image.blob[off:off + count])


def rust_debug_str(s: str) -> str:
    """Match Rust str::fmt::Debug formatting for printable UTF-8/ASCII strings."""
    out = ['"']
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\0":
            out.append("\\0")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def rust_limited_display(text: str, budget: int = 10_000) -> str:
    raw = text.encode("utf-8")
    if len(raw) < budget:
        return text
    cut = budget
    while cut > 0 and cut < len(raw) and (raw[cut] & 0xC0) == 0x80:
        cut -= 1
    return raw[:cut].decode("utf-8") + "[...]"


def rust_parse_u64(s: str) -> int | None:
    """Exact Rust core::num::<impl u64>::from_str semantics."""
    if not s:
        return None
    if s[0] == "+":
        s = s[1:]
        if not s:
            return None
    val = 0
    for ch in s:
        if not ("0" <= ch <= "9"):
            return None
        val = val * 10 + (ord(ch) - 48)
        if val > 0xFFFFFFFFFFFFFFFF:
            return None
    return val


def model_numeric_paths(dir_entries: list[str], outer: str) -> list[str]:
    """Exact model of #115 0x15623e0 (numeric_paths ascending, suffix_len=0)."""
    prefix = outer + "/"
    heights: list[int] = []
    for entry in sorted(set(dir_entries)):
        if not entry.startswith(prefix):
            continue
        tail = entry[len(prefix):]
        h = rust_parse_u64(tail)
        if h is not None:
            heights.append(h)
    heights.sort()
    return [f"{prefix}{h}" for h in heights]


class PatchedMemory(x.Memory):
    """Memory supporting writable Once globals at 0x64f01c0..0x64f0200 and patched .rodata reads."""

    def __init__(self, image: x.Image, patches: dict[int, int] | None = None):
        super().__init__(image)
        self.patches = patches or {}
        self.once_region = bytearray(0x40)

    def locate(self, addr: int, count: int):
        if 0x64F01C0 <= addr and addr + count <= 0x64F0200:
            return self.once_region, addr - 0x64F01C0
        return super().locate(addr, count)

    def bytes_at(self, addr: int, count: int) -> bytes:
        data = super().bytes_at(addr, count)
        if self.patches:
            buf = None
            for i in range(count):
                if addr + i in self.patches:
                    if buf is None:
                        buf = bytearray(data)
                    buf[i] = self.patches[addr + i]
            if buf is not None:
                return bytes(buf)
        return data


def run_subcall(m: x.Machine, entry: int, args: dict[int, int]) -> int:
    """Execute a nested native #115 function call on the same Machine."""
    saved_regs = list(m.regs)
    saved_xmm = list(m.xmm)
    saved_flags = (m.cf, m.zf, m.sf, m.of, m.pf, set(m.unsupported_flags))

    for r, v in args.items():
        m.regs[r] = v
    # Align stack to 16 bytes before pushing return sentinel.
    m.regs[x.RSP] = (m.regs[x.RSP] - 0x80) & ~0xF
    m.push(x.RETURN_SENTINEL)
    top = m.regs[x.RSP]
    saved_callee = {reg: m.regs[reg] for reg in x.CALLEE_SAVED}
    pc = entry
    limit = m.step_limit
    while pc != x.RETURN_SENTINEL:
        limit -= 1
        if limit < 0:
            raise x.Halt("subcall step limit at %#x" % pc)
        row = m.cache.get(pc)
        if row is None:
            row = x.decode(m.read_code, pc)
            m.cache[pc] = row
        m.seen.add(pc)
        m.steps += 1
        pc = m.step(row)
    if m.regs[x.RSP] != top + 8:
        raise x.Halt("subcall unbalanced stack at %#x" % entry)
    for reg, val in saved_callee.items():
        if m.regs[reg] != val:
            raise x.Halt("subcall clobbered callee-saved reg %d at %#x" % (reg, entry))
    ret = m.regs[x.RAX]

    m.regs[:] = saved_regs
    m.xmm[:] = saved_xmm
    m.cf, m.zf, m.sf, m.of, m.pf, m.unsupported_flags = saved_flags
    return ret


class TwinHarness:
    def __init__(self, image: x.Image, twin_entry: int, case: dict,
                 patches: dict[int, int] | None = None, out_fill: int = 0xA5):
        self.image = image
        self.rel = image.relative()
        self.twin_entry = twin_entry
        self.case = case
        self.out_fill = out_fill

        self.m = x.Machine(image, patches=patches)
        self.m.memory = PatchedMemory(image, patches=patches)
        self.m.memory.reset()
        self.heap_ptr = x.HEAP_BASE + 0x1000
        self.live_allocs: dict[int, int] = {}
        self.owned_errors: dict[int, str] = {}
        self.dropped_errors = 0
        self.last_error_msg: str | None = None
        self.once_inits = 0
        self.once_sites: list[str] = []
        self.outer_probed: str | None = None
        self.is_file_probes: list[str] = []
        self.fmt_bufs: dict[int, list[str]] = {}
        self.next_fmt_id = 1
        # Map BTreeSet root VA -> list[str] entries (in sorted BTreeSet order).
        self.btree_nodes: dict[int, list[str]] = {}
        self.btree_drain_pos: dict[int, int] = {}

        # Configure Once region at 0x64f01c0..0x64f0200.
        self.m.memory.write(ONCE_CLOSURE_SLOT, 8, 0x1568DE0)
        self.m.memory.write(ONCE_GATE_VA, 4, 3 if case["once_uninit"] else 0)

        # Populate synthetic vtables and all pinned RELATIVE / GLOB_DAT slots.
        self.m.memory.statics[SYNTH_FMT_VTABLE + 0x18] = SYNTH_FMT_WRITE_STR
        self.m.memory.statics[SYNTH_ERR_DROP_VTABLE + 0x00] = SYNTH_ERR_DROP_FN
        for slot, dest in RELATIVE_SLOTS.items():
            if slot != ONCE_CLOSURE_SLOT:
                self.m.memory.statics[slot] = dest
        self.m.memory.statics[SLOT_MEMCPY] = SYNTH_MEMCPY
        self.m.memory.statics[SLOT_BCMP] = SYNTH_BCMP

        self.m.real = REAL_EXECUTED
        self._install_hooks()

    def alloc(self, size: int, tracked: bool = True, fill: int | None = None) -> int:
        n = max(size, 1)
        va = (self.heap_ptr + 15) & ~15
        self.heap_ptr = va + n + 16
        require(self.heap_ptr < x.HEAP_BASE + x.HEAP_SIZE, "heap exhausted")
        if fill is not None:
            self.m.memory.put_bytes(va, bytes([fill]) * n)
        if tracked:
            self.live_allocs[va] = size
        return va

    def free(self, ptr: int, size: int) -> None:
        if ptr not in self.live_allocs:
            raise x.Halt("free of untracked ptr %#x (size=%d)" % (ptr, size))
        expected = self.live_allocs.pop(ptr)
        if expected != size:
            raise x.Halt("free size mismatch at %#x: got %d expected %d" % (ptr, size, expected))

    def read_str(self, ptr: int, length: int) -> str:
        if length == 0:
            return ""
        return self.m.memory.bytes_at(ptr, length).decode("utf-8")

    def read_rust_string(self, va: int) -> str:
        ptr = self.m.memory.read(va + 0x08, 8)
        length = self.m.memory.read(va + 0x10, 8)
        return self.read_str(ptr, length)

    def write_rust_string(self, dst_va: int, text: str, tracked: bool = True,
                          zero_cap_if_empty: bool = False) -> tuple[int, int]:
        raw = text.encode("utf-8")
        if not raw and zero_cap_if_empty:
            self.m.memory.write(dst_va + 0x00, 8, 0)
            self.m.memory.write(dst_va + 0x08, 8, 1)
            self.m.memory.write(dst_va + 0x10, 8, 0)
            return (0, 0)
        cap = max(len(raw), 1)
        buf = self.alloc(cap, tracked=tracked)
        if raw:
            self.m.memory.put_bytes(buf, raw)
        self.m.memory.write(dst_va + 0x00, 8, cap)
        self.m.memory.write(dst_va + 0x08, 8, buf)
        self.m.memory.write(dst_va + 0x10, 8, len(raw))
        return (buf, cap)

    def append_to_rust_string(self, str_va: int, text: str) -> None:
        cur = self.read_rust_string(str_va)
        old_cap = self.m.memory.read(str_va + 0x00, 8)
        old_ptr = self.m.memory.read(str_va + 0x08, 8)
        if old_cap != 0:
            self.free(old_ptr, old_cap)
        new_text = cur + text
        if not new_text:
            self.m.memory.write(str_va + 0x00, 8, 0)
            self.m.memory.write(str_va + 0x08, 8, 1)
            self.m.memory.write(str_va + 0x10, 8, 0)
        else:
            self.write_rust_string(str_va, new_text, tracked=True)

    def make_error_obj(self, msg: str) -> int:
        va = self.alloc(16, tracked=False)
        self.m.memory.write(va, 8, SYNTH_ERR_DROP_VTABLE)
        self.owned_errors[va] = msg
        self.last_error_msg = msg
        return va

    def format_write_str(self, fmt_ptr: int, text: str) -> None:
        data_ptr = self.m.memory.read(fmt_ptr + 0x00, 8)
        vtable_ptr = self.m.memory.read(fmt_ptr + 0x08, 8)
        if vtable_ptr == SYNTH_FMT_VTABLE:
            self.fmt_bufs[data_ptr].append(text)
        elif vtable_ptr == 0x6408BE8:
            self.append_to_rust_string(data_ptr, text)
        elif vtable_ptr in (0x6433888, 0x64B0EC0):
            # Execute native #115 LimitedWriter::write_str (0x14cd3b0) directly — no Python mock!
            raw = text.encode("utf-8")
            tmp_buf = self.alloc(len(raw), tracked=False)
            if raw:
                self.m.memory.put_bytes(tmp_buf, raw)
            ret = run_subcall(
                self.m,
                FN_LIMITED_WRITE_STR,
                {x.RDI: data_ptr, x.RSI: tmp_buf, x.RDX: len(raw)},
            )
            require((ret & 0xFF) == 0, "native LimitedWriter::write_str returned Err")
        else:
            raise x.Halt("unknown fmt vtable %#x" % vtable_ptr)

    def render_compact_template(self, fmt_ptr: int, tmpl_va: int, args_va: int) -> None:
        pos = tmpl_va
        arg_idx = 0
        while True:
            b = self.m.memory.read(pos, 1)
            if b == 0:
                break
            if b == 0xC0:
                arg_ptr = self.m.memory.read(args_va + 16 * arg_idx, 8)
                fmt_fn = self.m.memory.read(args_va + 16 * arg_idx + 8, 8)
                arg_idx += 1
                self.dispatch_fmt_arg(fmt_fn, arg_ptr, fmt_ptr)
                pos += 1
            elif b < 0x80:
                lit = self.m.memory.bytes_at(pos + 1, b).decode("utf-8")
                self.format_write_str(fmt_ptr, lit)
                pos += 1 + b
            else:
                raise x.Halt("unsupported compact format opcode %#x at %#x" % (b, pos))

    def dispatch_fmt_arg(self, fmt_fn: int, arg_ptr: int, fmt_ptr: int) -> None:
        if fmt_fn in self.m.real:
            ret = run_subcall(self.m, fmt_fn, {x.RDI: arg_ptr, x.RSI: fmt_ptr})
            require((ret & 0xFF) == 0, "native fmt callback %#x returned Err" % fmt_fn)
            return
        if fmt_fn == 0x1688720:  # core::fmt::Arguments::fmt
            tmpl = self.m.memory.read(arg_ptr + 0x00, 8)
            args = self.m.memory.read(arg_ptr + 0x08, 8)
            self.render_compact_template(fmt_ptr, tmpl, args)
            return
        raise x.Halt("unhandled fmt_fn %#x" % fmt_fn)

    def format_to_py_str(self, tmpl_va: int, args_va: int) -> str:
        fid = self.next_fmt_id
        self.next_fmt_id += 1
        self.fmt_bufs[fid] = []
        fmt_va = self.alloc(32, tracked=False)
        self.m.memory.write(fmt_va + 0x00, 8, fid)
        self.m.memory.write(fmt_va + 0x08, 8, SYNTH_FMT_VTABLE)
        self.render_compact_template(fmt_va, tmpl_va, args_va)
        return "".join(self.fmt_bufs.pop(fid))

    def build_btree_node(self, entries: list[str], tracked_strings: bool) -> tuple[int, int]:
        """Build a BTreeSet leaf-shaped node buffer: [node + 8 + idx*24] = String {cap, ptr, len}."""
        if not entries:
            return (0, 0)
        n = len(entries)
        node_size = 8 + n * 24
        node_va = self.alloc(node_size, tracked=False)
        self.m.memory.write(node_va, 8, 0)
        for i, s in enumerate(entries):
            self.write_rust_string(node_va + 8 + i * 24, s, tracked=tracked_strings, zero_cap_if_empty=True)
        self.btree_nodes[node_va] = list(entries)
        return (node_va, n)

    def _install_hooks(self) -> None:
        case = self.case
        global_markers = set(case["global_markers"])
        evm_markers = set(case["evm_markers"])

        def hook_alloc(m: x.Machine) -> None:
            size = m.regs[x.RDI]
            m.regs[x.RAX] = self.alloc(size, tracked=True)

        def hook_dealloc(m: x.Machine) -> None:
            ptr, size, flags = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
            require(flags == 0, "sdallocx flags != 0: %#x" % flags)
            self.free(ptr, size)
            m.regs[x.RAX] = 0

        def hook_memcpy(m: x.Machine) -> None:
            dst, src, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
            if n:
                m.memory.copy(dst, src, n)
            m.regs[x.RAX] = dst

        def hook_bcmp(m: x.Machine) -> None:
            p1, p2, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
            if n == 0:
                m.regs[x.RAX] = 0
            else:
                b1 = m.memory.bytes_at(p1, n)
                b2 = m.memory.bytes_at(p2, n)
                m.regs[x.RAX] = 0 if b1 == b2 else 1

        def hook_memrchr(m: x.Machine) -> None:
            needle = m.regs[x.RDI] & 0xFF
            ptr, length = m.regs[x.RSI], m.regs[x.RDX]
            m.keep_rdx = True
            if length == 0:
                m.regs[x.RAX] = 0
                m.regs[x.RDX] = 0
                return
            hay = m.memory.bytes_at(ptr, length)
            idx = hay.rfind(bytes([needle]))
            if idx == -1:
                m.regs[x.RAX] = 0
                m.regs[x.RDX] = 0
            else:
                m.regs[x.RAX] = 1
                m.regs[x.RDX] = idx

        def hook_fmt_format(m: x.Machine) -> None:
            out_va, tmpl_va, args_va = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
            rendered = self.format_to_py_str(tmpl_va, args_va)
            self.write_rust_string(out_va, rendered, tracked=True, zero_cap_if_empty=True)
            m.regs[x.RAX] = out_va

        def hook_fmt_write(m: x.Machine) -> None:
            writer_data, writer_vtable, tmpl_va, args_va = (
                m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX], m.regs[x.RCX]
            )
            fmt_va = self.alloc(32, tracked=False)
            m.memory.write(fmt_va + 0x00, 8, writer_data)
            m.memory.write(fmt_va + 0x08, 8, writer_vtable)
            self.render_compact_template(fmt_va, tmpl_va, args_va)
            m.regs[x.RAX] = 0

        def hook_fmt_pad(m: x.Machine) -> None:
            fmt_ptr, str_ptr, str_len = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
            self.format_write_str(fmt_ptr, self.read_str(str_ptr, str_len))
            m.regs[x.RAX] = 0

        def hook_synth_write_str(m: x.Machine) -> None:
            fid, str_ptr, str_len = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
            self.fmt_bufs[fid].append(self.read_str(str_ptr, str_len))
            m.regs[x.RAX] = 0

        def hook_to_upper(m: x.Machine) -> None:
            out_va, src_ptr, src_len = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
            text = self.read_str(src_ptr, src_len).upper()
            self.write_rust_string(out_va, text, tracked=True, zero_cap_if_empty=True)
            m.regs[x.RAX] = out_va

        def hook_debug_list_entry(m: x.Machine) -> None:
            # rdi = &mut DebugList { fmt_ptr: +0, has_err: +8, has_fields: +9 }
            # rsi = elem_ptr, rdx = vtable
            dl_va, elem_ptr, vtable = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
            fmt_ptr = m.memory.read(dl_va + 0x00, 8)
            has_fields = m.memory.read(dl_va + 0x09, 1)
            if has_fields:
                self.format_write_str(fmt_ptr, ", ")
            else:
                m.memory.write(dl_va + 0x09, 1, 1)
            if vtable in (0x64333E0, 0x64A17F0):
                # elem_ptr is &&String
                str_va = m.memory.read(elem_ptr, 8)
                s = self.read_rust_string(str_va)
            elif vtable in (0x6433500, 0x64A1870):
                # elem_ptr is &&&String (Vec<&String> element pointer)
                p1 = m.memory.read(elem_ptr, 8)
                str_va = m.memory.read(p1, 8)
                s = self.read_rust_string(str_va)
            else:
                raise x.Halt("unknown DebugList vtable %#x" % vtable)
            quoted = rust_debug_str(s)
            self.format_write_str(fmt_ptr, '"')
            self.format_write_str(fmt_ptr, quoted[1:-1])
            self.format_write_str(fmt_ptr, '"')
            m.regs[x.RAX] = dl_va

        def hook_debug_set_entries(m: x.Machine) -> None:
            # rdi = &mut DebugSet { fmt_ptr: +0, has_err: +8, has_fields: +9 }
            # rsi = &Iter { ..., root: +0x10, height: +0x18, ..., len: +0x40 }
            ds_va, iter_va = m.regs[x.RDI], m.regs[x.RSI]
            fmt_ptr = m.memory.read(ds_va + 0x00, 8)
            root_va = m.memory.read(iter_va + 0x10, 8)
            entries = self.btree_nodes.get(root_va, [])
            for i, s in enumerate(entries):
                if i > 0:
                    self.format_write_str(fmt_ptr, ", ")
                quoted = rust_debug_str(s)
                self.format_write_str(fmt_ptr, '"')
                self.format_write_str(fmt_ptr, quoted[1:-1])
                self.format_write_str(fmt_ptr, '"')
            m.regs[x.RAX] = ds_va

        def hook_err_drop(m: x.Machine) -> None:
            err_va = m.regs[x.RDI]
            require(err_va in self.owned_errors, "drop of unknown error %#x" % err_va)
            self.dropped_errors += 1
            m.regs[x.RAX] = 0

        def hook_anyhow_msg(m: x.Machine) -> None:
            # rdi = &mut String (consumed into anyhow::Error)
            str_va = m.regs[x.RDI]
            msg = self.read_rust_string(str_va)
            cap = m.memory.read(str_va + 0x00, 8)
            ptr = m.memory.read(str_va + 0x08, 8)
            if cap != 0:
                self.free(ptr, cap)
            m.regs[x.RAX] = self.make_error_obj(msg)

        def hook_call_once(m: x.Machine) -> None:
            gate_va = m.regs[x.RDI]
            require(gate_va == ONCE_GATE_VA, "unexpected Once gate %#x" % gate_va)
            self.once_inits += 1
            if not case["once_sticky"]:
                m.memory.write(ONCE_GATE_VA, 4, 0)
            m.regs[x.RAX] = 0

        def hook_is_dir(m: x.Machine) -> None:
            path = self.read_str(m.regs[x.RDI], m.regs[x.RSI])
            self.outer_probed = path
            m.regs[x.RAX] = 1 if case["outer_is_dir"] else 0

        def hook_is_file(m: x.Machine) -> None:
            path = self.read_str(m.regs[x.RDI], m.regs[x.RSI])
            self.is_file_probes.append(path)
            ok = False
            if path.endswith("/CHECKPOINT_COMPLETE"):
                base = path[: -len("/CHECKPOINT_COMPLETE")]
                ok = base in global_markers
            elif path.endswith("/CHECKPOINT_COMPLETE_EVMSTATE"):
                base = path[: -len("/CHECKPOINT_COMPLETE_EVMSTATE")]
                ok = base in evm_markers
            m.regs[x.RAX] = 1 if ok else 0

        def hook_dirs_in_dir(m: x.Machine) -> None:
            # rdi = sret Result<BTreeSet<String>, anyhow::Error> (32 bytes)
            # rsi = dir_ptr, rdx = dir_len, rcx = Location*
            out_va, dir_ptr, dir_len, loc_va = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX], m.regs[x.RCX]
            expected_loc = 0x6432DB8 if self.twin_entry == FN_TWIN_A else 0x64B7E78
            require(loc_va == expected_loc, "unexpected Location %#x" % loc_va)
            _dir = self.read_str(dir_ptr, dir_len)
            if case["read_dir_err"] is not None:
                err_va = self.make_error_obj(case["read_dir_err"])
                m.memory.write(out_va + 0x00, 8, 1)
                m.memory.write(out_va + 0x08, 8, err_va)
                m.memory.write(out_va + 0x10, 8, 0)
                m.memory.write(out_va + 0x18, 8, 0)
            else:
                sorted_entries = sorted(set(case["dir_entries"]))
                root_va, n = self.build_btree_node(sorted_entries, tracked_strings=True)
                m.memory.write(out_va + 0x00, 8, 0)
                m.memory.write(out_va + 0x08, 8, root_va)
                m.memory.write(out_va + 0x10, 8, 0)
                m.memory.write(out_va + 0x18, 8, n)
            m.regs[x.RAX] = out_va

        def hook_btree_clone(m: x.Machine) -> None:
            # rdi = sret BTreeSet<String> (24 B), rsi = root_va, rdx = height
            out_va, root_va, height = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
            entries = self.btree_nodes[root_va]
            clone_root, n = self.build_btree_node(entries, tracked_strings=False)
            m.memory.write(out_va + 0x00, 8, clone_root)
            m.memory.write(out_va + 0x08, 8, height)
            m.memory.write(out_va + 0x10, 8, n)
            m.regs[x.RAX] = out_va

        def hook_numeric_paths(m: x.Machine) -> None:
            # rdi = sret Vec<String> (24 B), rsi = &mut BTreeSet<String>, rdx = dir_ptr, rcx = dir_len, r8 = suffix_len
            out_va, btree_va, dir_ptr, dir_len, suffix_len = (
                m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX], m.regs[x.RCX], m.regs[x.R8]
            )
            require(suffix_len == 0, "expected suffix_len == 0, got %d" % suffix_len)
            outer = self.read_str(dir_ptr, dir_len)
            root_va = m.memory.read(btree_va + 0x00, 8)
            entries = self.btree_nodes.get(root_va, [])
            if case["numeric_paths_override"] is not None:
                paths = list(case["numeric_paths_override"])
            else:
                paths = model_numeric_paths(entries, outer)
            n = len(paths)
            if n == 0:
                ecap = int(case["empty_paths_cap"])
                if ecap > 0:
                    buf = self.alloc(ecap * 24, tracked=True)
                    m.memory.write(out_va + 0x00, 8, ecap)
                    m.memory.write(out_va + 0x08, 8, buf)
                    m.memory.write(out_va + 0x10, 8, 0)
                else:
                    m.memory.write(out_va + 0x00, 8, 0)
                    m.memory.write(out_va + 0x08, 8, 8)
                    m.memory.write(out_va + 0x10, 8, 0)
            else:
                cap = n
                buf = self.alloc(cap * 24, tracked=True)
                for i, p in enumerate(paths):
                    self.write_rust_string(buf + i * 24, p, tracked=True, zero_cap_if_empty=True)
                m.memory.write(out_va + 0x00, 8, cap)
                m.memory.write(out_va + 0x08, 8, buf)
                m.memory.write(out_va + 0x10, 8, n)
            m.regs[x.RAX] = out_va

        def hook_btree_drain_next(m: x.Machine) -> None:
            # rdi = out_ptr (24 B: [0]=node_or_0, [8]=_, [16]=idx), rsi = &mut IntoIter
            out_va, iter_va = m.regs[x.RDI], m.regs[x.RSI]
            present = m.memory.read(iter_va + 0x00, 8)
            if present == 0:
                m.memory.write(out_va + 0x00, 8, 0)
                m.regs[x.RAX] = out_va
                return
            root_va = m.memory.read(iter_va + 0x10, 8)
            entries = self.btree_nodes.get(root_va, [])
            pos = self.btree_drain_pos.get(root_va, 0)
            if pos >= len(entries):
                m.memory.write(out_va + 0x00, 8, 0)
                m.memory.write(iter_va + 0x00, 8, 0)
            else:
                self.btree_drain_pos[root_va] = pos + 1
                m.memory.write(out_va + 0x00, 8, root_va)
                m.memory.write(out_va + 0x08, 8, 0)
                m.memory.write(out_va + 0x10, 8, pos)
            m.regs[x.RAX] = out_va

        def make_grow_hook(elem_size: int):
            def hook_grow(m: x.Machine) -> None:
                vec_va = m.regs[x.RDI]
                old_cap = m.memory.read(vec_va + 0x00, 8)
                old_ptr = m.memory.read(vec_va + 0x08, 8)
                new_cap = max(old_cap * 2, 4)
                new_ptr = self.alloc(new_cap * elem_size, tracked=True)
                if old_cap > 0:
                    old_bytes = m.memory.bytes_at(old_ptr, old_cap * elem_size)
                    m.memory.put_bytes(new_ptr, old_bytes)
                    self.free(old_ptr, old_cap * elem_size)
                m.memory.write(vec_va + 0x00, 8, new_cap)
                m.memory.write(vec_va + 0x08, 8, new_ptr)
                m.regs[x.RAX] = 0
            return hook_grow

        self.m.slots[0x6355830] = hook_alloc
        self.m.slots[0x635DE30] = hook_dealloc
        self.m.slots[SYNTH_MEMCPY] = hook_memcpy
        self.m.slots[SYNTH_BCMP] = hook_bcmp
        self.m.slots[0x1681990] = hook_memrchr
        self.m.slots[0x141E3A0] = hook_fmt_format
        self.m.slots[0x1680500] = hook_fmt_write
        self.m.slots[0x167FA70] = hook_fmt_pad
        self.m.slots[SYNTH_FMT_WRITE_STR] = hook_synth_write_str
        self.m.slots[0x141D8F0] = hook_to_upper
        self.m.slots[0x167E150] = hook_debug_list_entry
        self.m.slots[SYNTH_ERR_DROP_FN] = hook_err_drop
        self.m.slots[0x5C87D50] = hook_call_once
        self.m.slots[0x1500A60] = hook_is_dir
        self.m.slots[0x1500D20] = hook_is_file
        self.m.slots[0x1501290] = hook_dirs_in_dir
        self.m.slots[0x15623E0] = hook_numeric_paths
        self.m.slots[0x43BBE20] = make_grow_hook(32)
        self.m.slots[0x16A0650] = make_grow_hook(8)

        # Direct call stubs (both twins).
        self.m.calls[FN_A_BTREE_CLONE] = hook_btree_clone
        self.m.calls[FN_B_BTREE_CLONE] = hook_btree_clone
        self.m.calls[FN_A_ANYHOW_MSG] = hook_anyhow_msg
        self.m.calls[FN_B_ANYHOW_MSG] = hook_anyhow_msg
        self.m.calls[FN_A_BTREE_DRAIN] = hook_btree_drain_next
        self.m.calls[FN_B_BTREE_DRAIN] = hook_btree_drain_next
        self.m.calls[0x25F8440] = hook_debug_set_entries
        self.m.calls[0x50EDE10] = hook_debug_set_entries

        # Wrap step() lightly to record exact Once call site offsets cleanly.
        orig_step = self.m.step
        twin_base = self.twin_entry

        def tracked_step(row):
            if row.op == "calli" and row.a and row.a[0] == "m" and row.a[4] == SLOT_CALL_ONCE:
                off = row.next - twin_base
                site = ONCE_SITE_OFFSETS.get(off, hex(off))
                self.once_sites.append(site)
            return orig_step(row)

        self.m.step = tracked_step

    def run(self) -> tuple[dict, set[int], int]:
        # Allocate &DbHome (String { cap, ptr, len } at offset 0) and 32-byte sret buffer.
        home_va = self.alloc(32, tracked=False, fill=self.out_fill)
        self.write_rust_string(home_va, self.case["home"], tracked=False, zero_cap_if_empty=True)
        out_va = self.alloc(32, tracked=False, fill=self.out_fill)

        ret = self.m.run(
            self.twin_entry,
            {
                x.RDI: out_va,
                x.RSI: home_va,
                x.RDX: int(self.case["height"]),
            },
        )
        require(ret == out_va, "sret return pointer mismatch: got %#x expected %#x" % (ret, out_va))

        out_cap = self.m.memory.read(out_va + 0x00, 8)
        if out_cap == (1 << 63):
            found = None
        else:
            out_ptr = self.m.memory.read(out_va + 0x08, 8)
            out_len = self.m.memory.read(out_va + 0x10, 8)
            out_h = self.m.memory.read(out_va + 0x18, 8)
            path_s = self.read_str(out_ptr, out_len)
            # Release caller-owned returned String so leak check verifies 0 leaked bytes!
            if out_cap != 0:
                self.free(out_ptr, out_cap)
            found = {"path": path_s, "height": out_h}

        if self.last_error_msg is not None:
            if not self.case["outer_is_dir"]:
                stage = "missing"
            elif self.case["read_dir_err"] is not None:
                stage = "listing_err"
            elif self.last_error_msg.startswith("no checkpoints to load:"):
                stage = "no_heights"
            else:
                stage = "no_complete"
        else:
            stage = "ok_hit" if found is not None else "ok_miss"

        result = {
            "outer": self.outer_probed,
            "found": found,
            "scan_stage": stage,
            "error_msg": self.last_error_msg,
            "is_file_probes": self.is_file_probes,
            "once_inits": self.once_inits,
            "once_sites": self.once_sites,
            "dropped_errors": self.dropped_errors,
            "leaks": len(self.live_allocs),
        }
        return result, set(self.m.seen), self.m.steps


def model_case(case: dict) -> dict:
    """Independent Python specification model for #115 0x25d3f20 / 0x59ffa30."""
    once_uninit = bool(case["once_uninit"])
    once_sticky = bool(case["once_sticky"])
    once_state = 3 if once_uninit else 0
    once_sites: list[str] = []

    def check_once(site: str) -> None:
        nonlocal once_state
        if once_state != 0:
            once_sites.append(site)
            if not once_sticky:
                once_state = 0

    check_once("entry")
    outer = f"{case['home']}/checkpoint"
    is_file_probes: list[str] = []

    if not case["outer_is_dir"]:
        msg = rust_limited_display(f"checkpoint outer dir does not exist {outer}")
        check_once("err_return")
        return {
            "outer": outer,
            "found": None,
            "scan_stage": "missing",
            "error_msg": msg,
            "is_file_probes": is_file_probes,
            "once_inits": len(once_sites),
            "once_sites": once_sites,
            "dropped_errors": 1,
            "leaks": 0,
        }

    if case["read_dir_err"] is not None:
        check_once("err_return")
        return {
            "outer": outer,
            "found": None,
            "scan_stage": "listing_err",
            "error_msg": case["read_dir_err"],
            "is_file_probes": is_file_probes,
            "once_inits": len(once_sites),
            "once_sites": once_sites,
            "dropped_errors": 1,
            "leaks": 0,
        }

    btree_sorted = sorted(set(case["dir_entries"]))
    if case["numeric_paths_override"] is not None:
        paths_asc = list(case["numeric_paths_override"])
    else:
        paths_asc = model_numeric_paths(btree_sorted, outer)

    if not paths_asc:
        rendered_set = "{" + ", ".join(rust_debug_str(s) for s in btree_sorted) + "}"
        msg = rust_limited_display(f"no checkpoints to load: {rendered_set}")
        check_once("err_return")
        return {
            "outer": outer,
            "found": None,
            "scan_stage": "no_heights",
            "error_msg": msg,
            "is_file_probes": is_file_probes,
            "once_inits": len(once_sites),
            "once_sites": once_sites,
            "dropped_errors": 1,
            "leaks": 0,
        }

    paths = list(reversed(paths_asc))
    global_markers = set(case["global_markers"])
    evm_markers = set(case["evm_markers"])
    completed: list[tuple[str, int]] = []
    rejected: list[str] = []

    for p in paths:
        # Exact rsplit('/').next()
        idx = p.rfind("/")
        tail = p[idx + 1:] if idx != -1 else p
        h = rust_parse_u64(tail)
        if h is None:
            continue
        m1 = f"{p}/CHECKPOINT_COMPLETE"
        is_file_probes.append(m1)
        if p in global_markers:
            completed.append((p, h))
            continue
        m2 = f"{p}/CHECKPOINT_COMPLETE_EVMSTATE"
        is_file_probes.append(m2)
        if p in evm_markers:
            completed.append((p, h))
            continue
        check_once("reject1")
        check_once("reject2")
        rejected.append(p)

    if not completed:
        p_dbg = "[" + ", ".join(rust_debug_str(s) for s in paths) + "]"
        r_dbg = "[" + ", ".join(rust_debug_str(s) for s in rejected) + "]"
        msg = rust_limited_display(f"unable to load any current checkpoint from {p_dbg} {r_dbg}")
        check_once("err_return")
        return {
            "outer": outer,
            "found": None,
            "scan_stage": "no_complete",
            "error_msg": msg,
            "is_file_probes": is_file_probes,
            "once_inits": len(once_sites),
            "once_sites": once_sites,
            "dropped_errors": 1,
            "leaks": 0,
        }

    check_once("nonempty")
    req = int(case["height"])
    found = None
    for p, h in completed:
        if h == req:
            found = {"path": p, "height": h}
            break
    return {
        "outer": outer,
        "found": found,
        "scan_stage": "ok_hit" if found is not None else "ok_miss",
        "error_msg": None,
        "is_file_probes": is_file_probes,
        "once_inits": len(once_sites),
        "once_sites": once_sites,
        "dropped_errors": 0,
        "leaks": 0,
    }


def build_cases() -> list[dict]:
    cases: list[dict] = []

    def add(
        cid: str,
        home: str,
        height: int,
        outer_is_dir: bool = True,
        read_dir_err: str | None = None,
        dir_entries: list[str] | None = None,
        numeric_paths_override: list[str] | None = None,
        empty_paths_cap: int = 0,
        global_markers: list[str] | None = None,
        evm_markers: list[str] | None = None,
        once_uninit: bool = False,
        once_sticky: bool = False,
    ) -> None:
        cases.append({
            "id": cid,
            "home": home,
            "height": height,
            "outer_is_dir": outer_is_dir,
            "read_dir_err": read_dir_err,
            "dir_entries": list(dir_entries or []),
            "numeric_paths_override": numeric_paths_override,
            "empty_paths_cap": empty_paths_cap,
            "global_markers": list(global_markers or []),
            "evm_markers": list(evm_markers or []),
            "once_uninit": once_uninit,
            "once_sticky": once_sticky,
        })

    # Error path 1: missing outer directory (cached, sticky Once, empty home, >10k LimitedDisplay).
    add("c01_missing_outer_basic", "/db/home", 42, outer_is_dir=False)
    add("c02_missing_outer_once_sticky", "/db/home", 42, outer_is_dir=False, once_uninit=True, once_sticky=True)
    add("c03_missing_outer_empty_home", "", 0, outer_is_dir=False, once_uninit=True, once_sticky=False)
    # Multi-byte UTF-8 '🦀' (4 bytes) straddles byte 10,000 to verify LimitedWriter char-boundary rollback!
    add("c04_missing_outer_over_10k_limited", "/" + "a" * 9962 + "🦀xyz", 1, outer_is_dir=False)

    # Error path 2: dirs_in_dir listing error.
    add("c05_read_dir_error_once_sticky", "/db/home", 10, read_dir_err="permission denied",
        once_uninit=True, once_sticky=True)

    # Error path 3: no numeric heights (empty BTreeSet, non-numeric BTreeSet incl empty string,
    # non-zero empty Vec capacity, >10k LimitedDisplay with leading multi-byte char crossing budget -> rcx==0).
    add("c06_no_heights_empty_dir", "/db/home", 1, dir_entries=[])
    add("c07_no_heights_non_numeric_and_empty_str", "/db/home", 1,
        dir_entries=["", "/db/home/checkpoint/alpha", "/db/home/checkpoint/-1", "/db/home/checkpoint/3x"],
        empty_paths_cap=4, once_uninit=True, once_sticky=True)
    # "no checkpoints to load: {" (25 B) + '"' + 'a'*9968 + '"' + ", " + '"' = 9,998 B -> remaining = 2
    # right before writing "🦀tail" (4 B UTF-8), forcing rcx rollback all the way to 0 (0x14cd3db..0x14cd3dd),
    # followed by "🦚after" (sorts after '🦀' in BTreeSet) hitting rem == 0 early return (0x14cd3df..0x14cd3e1)!
    add("c08_no_heights_over_10k_limited", "/db/home", 1,
        dir_entries=["a" * 9968, "🦀tail", "🦚after"])

    # Error path 4: no completed markers (all rejected, >4 rejected to trigger rejected Vec growth,
    # all skipped invalid suffixes -> rejected cap == 0, >10k LimitedDisplay).
    add("c09_no_complete_single_rejected_once_sticky", "/db/home", 7,
        dir_entries=["/db/home/checkpoint/7"], once_uninit=True, once_sticky=True)
    add("c10_no_complete_six_rejected_vec_grow", "/db/home", 3,
        dir_entries=[f"/db/home/checkpoint/{i}" for i in range(6)],
        once_uninit=True, once_sticky=True)
    add("c11_no_complete_over_10k_limited", "/" + "p" * 2600, 1,
        dir_entries=["/" + "p" * 2600 + "/checkpoint/1", "/" + "p" * 2600 + "/checkpoint/2"])
    add("c12_no_complete_all_skipped_empty_rejected", "/db/home", 5,
        dir_entries=["/db/home/checkpoint/1"],
        numeric_paths_override=["/db/home/checkpoint/", "/db/home/checkpoint/+", "/db/home/checkpoint/-",
                                "/db/home/checkpoint/12a", "/db/home/checkpoint/18446744073709551616",
                                "/db/home/checkpoint/184467440737095516150", "/db/home/checkpoint/10000000000000000x"])

    # Success & exact-height match paths: global vs EVM fallback, descending order,
    # single-element skip reverse, multi-element reverse, Vec growth (>=5 completed),
    # hit at first / middle / last, miss without extra Once, duplicate heights, trailing slash,
    # u64::MAX / 0 / leading '+' / 17+ digit valid numbers, non-slashed & empty strings.
    add("c13_single_global_hit", "/db/home", 5000,
        dir_entries=["/db/home/checkpoint/5000"],
        global_markers=["/db/home/checkpoint/5000"])
    add("c14_single_evm_fallback_hit", "/db/home", 5000,
        dir_entries=["/db/home/checkpoint/5000"],
        evm_markers=["/db/home/checkpoint/5000"],
        once_uninit=True, once_sticky=True)
    add("c15_single_global_miss_no_err_once", "/db/home", 5001,
        dir_entries=["/db/home/checkpoint/5000"],
        global_markers=["/db/home/checkpoint/5000"],
        once_uninit=True, once_sticky=True)
    add("c16_trailing_slash_home_preserved", "/db/home/", 42,
        dir_entries=["/db/home//checkpoint/42", "/db/home//checkpoint/7"],
        evm_markers=["/db/home//checkpoint/42"])
    add("c17_mixed_markers_hit_first_drops_tail", "/db/home", 100,
        dir_entries=["/db/home/checkpoint/10", "/db/home/checkpoint/50", "/db/home/checkpoint/100"],
        global_markers=["/db/home/checkpoint/100", "/db/home/checkpoint/10"],
        evm_markers=["/db/home/checkpoint/50"])
    add("c18_mixed_markers_hit_middle_drops_both_sides", "/db/home", 50,
        dir_entries=["/db/home/checkpoint/10", "/db/home/checkpoint/50", "/db/home/checkpoint/100"],
        global_markers=["/db/home/checkpoint/100", "/db/home/checkpoint/10"],
        evm_markers=["/db/home/checkpoint/50"])
    add("c19_mixed_markers_hit_last_drops_prefix", "/db/home", 10,
        dir_entries=["/db/home/checkpoint/10", "/db/home/checkpoint/50", "/db/home/checkpoint/100"],
        global_markers=["/db/home/checkpoint/100", "/db/home/checkpoint/10"],
        evm_markers=["/db/home/checkpoint/50"])
    add("c20_mixed_accepted_and_rejected_once_sticky", "/db/home", 9,
        dir_entries=["/db/home/checkpoint/1", "/db/home/checkpoint/5", "/db/home/checkpoint/9",
                     "/db/home/checkpoint/12", "/db/home/checkpoint/20"],
        global_markers=["/db/home/checkpoint/20"],
        evm_markers=["/db/home/checkpoint/9"],
        once_uninit=True, once_sticky=True)
    add("c21_six_completed_triggers_completed_vec_grow", "/db/home", 2,
        dir_entries=[f"/db/home/checkpoint/{i}" for i in [0, 1, 2, 3, 4, 5]],
        global_markers=[f"/db/home/checkpoint/{i}" for i in [0, 2, 4]],
        evm_markers=[f"/db/home/checkpoint/{i}" for i in [1, 3, 5]])
    add("c22_alias_spellings_duplicate_canonical_rows", "/db/home", 42,
        dir_entries=["/db/home/checkpoint/+0042", "/db/home/checkpoint/0042", "/db/home/checkpoint/42"],
        evm_markers=["/db/home/checkpoint/42"])
    add("c23_u64_max_and_zero_and_17digit", "/db/home", (1 << 64) - 1,
        dir_entries=["/db/home/checkpoint/0", "/db/home/checkpoint/9",
                     "/db/home/checkpoint/10000000000000000",
                     "/db/home/checkpoint/18446744073709551615"],
        global_markers=["/db/home/checkpoint/0", "/db/home/checkpoint/10000000000000000"],
        evm_markers=["/db/home/checkpoint/18446744073709551615"])
    add("c24_zero_height_hit_with_u64_max_present", "/db/home", 0,
        dir_entries=["/db/home/checkpoint/0", "/db/home/checkpoint/18446744073709551615"],
        global_markers=["/db/home/checkpoint/0", "/db/home/checkpoint/18446744073709551615"])
    add("c25_override_plus_prefix_and_distinct_dup_order", "/db/home", 42,
        dir_entries=["/db/home/checkpoint/42"],
        numeric_paths_override=["/db/home/checkpoint/older_first/42", "/db/home/checkpoint/newer_second/+42"],
        global_markers=["/db/home/checkpoint/older_first/42", "/db/home/checkpoint/newer_second/+42"])
    add("c26_override_no_slash_bare_digits_and_edge_skips", "/db/home", 7,
        dir_entries=["", "/db/home/checkpoint/7"],
        numeric_paths_override=["", "7", "+", "-", "+9", "18446744073709551616", "184467440737095516150",
                                "10000000000000000x", "18446744073709551615"],
        global_markers=["7", "18446744073709551615"],
        evm_markers=["+9"])
    add("c27_override_empty_btree_completed_miss", "/db/home", 999,
        dir_entries=[],
        numeric_paths_override=["/db/home/checkpoint/1", "/db/home/checkpoint/99"],
        global_markers=["/db/home/checkpoint/1", "/db/home/checkpoint/99"])
    add("c28_once_single_init_not_sticky", "/db/home", 9,
        dir_entries=["/db/home/checkpoint/5", "/db/home/checkpoint/9"],
        evm_markers=["/db/home/checkpoint/9"],
        once_uninit=True, once_sticky=False)

    return cases


def verify_readelf_fdes() -> None:
    readelf = shutil.which("readelf")
    require(readelf is not None, "GNU readelf not found on PATH (prepend /opt/homebrew/opt/binutils/bin)")
    ver = subprocess.check_output([readelf, "--version"], text=True, stderr=subprocess.STDOUT)
    require("GNU readelf" in ver, "expected GNU readelf, got: %s" % ver.splitlines()[0])
    out = subprocess.check_output([readelf, "-wf", str(x.BINARY)], text=True, stderr=subprocess.DEVNULL)
    found: dict[int, tuple[int, int]] = {}
    pat = re.compile(r"pc=([0-9a-fA-F]+)\.\.([0-9a-fA-F]+)")
    wanted = set(EXACT_FDES.keys())
    for line in out.splitlines():
        if "FDE " not in line or "pc=" not in line:
            continue
        m = pat.search(line)
        if m:
            s = int(m.group(1), 16)
            if s in wanted:
                found[s] = (s, int(m.group(2), 16))
    for entry, (start, end, name) in EXACT_FDES.items():
        require(
            found.get(entry) == (start, end),
            "GNU readelf FDE mismatch for %s (%#x): got %r expected (%#x, %#x)"
            % (name, entry, found.get(entry), start, end),
        )


def verify_twin_isomorphism(image: x.Image) -> tuple[int, int, int, int]:
    """Prove exact instruction-for-instruction isomorphism between Twin A (0x25d3f20) and Twin B (0x59ffa30)."""
    sa, ea = image.exact_fde(FN_TWIN_A)
    sb, eb = image.exact_fde(FN_TWIN_B)
    require((ea - sa) == (eb - sb) == 3467, "twin byte length mismatch")
    ia = x.decode_range(image, sa, ea)
    ib = x.decode_range(image, sb, eb)
    require(len(ia) == len(ib) == 762, "twin instruction count mismatch: %d vs %d" % (len(ia), len(ib)))

    identical = 0
    same_target = 0
    twin_target = 0
    expected_twin_pairs = {
        FN_A_FMT_HOME: FN_B_FMT_HOME,
        FN_A_FMT_STR: FN_B_FMT_STR,
        FN_A_FMT_LIMITED: FN_B_FMT_LIMITED,
        FN_A_FMT_CAND: FN_B_FMT_CAND,
        FN_A_FMT_VEC1: FN_B_FMT_VEC1,
        FN_A_FMT_VEC2: FN_B_FMT_VEC2,
        FN_A_FMT_BTREE: FN_B_FMT_BTREE,
        FN_A_RSPLIT: FN_B_RSPLIT,
        FN_A_BTREE_CLONE: FN_B_BTREE_CLONE,
        FN_A_ANYHOW_MSG: FN_B_ANYHOW_MSG,
        FN_A_BTREE_DRAIN: FN_B_BTREE_DRAIN,
        FN_A_DROP_COMPLETED: FN_B_DROP_COMPLETED,
        FN_A_DROP_PATHS: FN_B_DROP_PATHS,
        FN_A_DROP_BTREE: FN_B_DROP_BTREE,
        0x6432DB8: 0x64B7E78,
        0x64304C0: 0x64A3EB8,
    }
    observed_pairs: dict[int, int] = {}

    for a, b in zip(ia, ib):
        require((a.va - sa) == (b.va - sb) and a.size == b.size and a.op == b.op,
                "twin structural mismatch at +%#x" % (a.va - sa))
        if a.data == b.data:
            identical += 1
            continue
        if a.op == "call":
            require(a.imm_at == 1 and a.imm_size == 4 and a.data[:1] == b.data[:1],
                    "unexpected call encoding diff at +%#x" % (a.va - sa))
            if a.target == b.target:
                same_target += 1
            else:
                twin_target += 1
                observed_pairs[a.target] = b.target
        elif a.rip_at is not None:
            require(
                a.data[:a.rip_at] == b.data[:b.rip_at] and a.data[a.rip_at + 4:] == b.data[b.rip_at + 4:],
                "non-disp32 byte diff at +%#x" % (a.va - sa),
            )
            ta = a.a[4] if (a.a and a.a[0] == "m") else a.b[4]
            tb = b.a[4] if (b.a and b.a[0] == "m") else b.b[4]
            if ta == tb:
                same_target += 1
            else:
                twin_target += 1
                observed_pairs[ta] = tb
        else:
            raise x.EvidenceError("unexpected non-RIP diff at +%#x" % (a.va - sa))

    require(observed_pairs == expected_twin_pairs,
            "twin target pair mismatch: %r" % (observed_pairs,))

    # Verify direct call counts: 14 E8 sites hitting 9 distinct targets on both twins.
    calls_a = [r.target for r in ia if r.op == "call"]
    calls_b = [r.target for r in ib if r.op == "call"]
    require(len(calls_a) == len(calls_b) == 14, "expected 14 direct call sites")
    require(len(set(calls_a)) == len(set(calls_b)) == 9, "expected 9 distinct direct callees")
    return len(ia), identical, same_target, twin_target


def verify_static(image: x.Image) -> tuple[dict[int, int], tuple[int, int, int, int], int, int]:
    insn_counts: dict[int, int] = {}
    for entry, (start, end, name) in EXACT_FDES.items():
        require(image.exact_fde(entry) == (start, end), "x86_115 FDE mismatch for %s (%#x)" % (name, entry))
        insn_counts[entry] = len(x.decode_range(image, start, end))
    verify_readelf_fdes()
    iso = verify_twin_isomorphism(image)

    rel = image.relative()
    for slot, dest in RELATIVE_SLOTS.items():
        require(rel.get(slot) == dest, "RELATIVE slot %#x: expected %#x got %r" % (slot, dest, rel.get(slot)))

    dynsym = image.named[".dynsym"]
    dynstr = image.named[".dynstr"]

    def sym_name(idx: int) -> str:
        st_name = struct.unpack_from("<I", image.blob, dynsym["offset"] + idx * 24)[0]
        end = image.blob.index(b"\x00", dynstr["offset"] + st_name)
        return image.blob[dynstr["offset"] + st_name:end].decode()

    rela_by_slot = {slot: (kind, addend, sym) for slot, kind, addend, sym in image.relocations()}
    for slot, expected_sym in GLOB_DAT_SLOTS.items():
        kind, addend, sym = rela_by_slot[slot]
        require(kind == 6 and addend == 0 and sym_name(sym) == expected_sym,
                "GLOB_DAT mismatch at %#x: got kind=%d sym=%s" % (slot, kind, sym_name(sym)))

    for va, expected_raw in PINNED_RODATA.items():
        got = raw_bytes(image, va, len(expected_raw))
        require(got == expected_raw, "rodata mismatch at %#x: got %r expected %r" % (va, got, expected_raw))

    for va, expected_loc in PINNED_LOCATIONS.items():
        got_loc = image.location(va, rel)
        require(got_loc == expected_loc, "Location mismatch at %#x: got %r expected %r" % (va, got_loc, expected_loc))

    # Caller census across .text for Twin A, Twin B, 0x4468c20, and 0x4468e30.
    text_va, text = image.text_bytes()

    def scan_callers(tgt: int):
        e8 = []
        pos = 0
        while True:
            idx = text.find(b"\xe8", pos)
            if idx == -1:
                break
            if idx + 5 <= len(text):
                rel32 = struct.unpack_from("<i", text, idx + 1)[0]
                va = text_va + idx
                if va + 5 + rel32 == tgt:
                    e8.append((va, image.fde(va)))
            pos = idx + 1
        rel_refs = sorted(slot for slot, dst in rel.items() if dst == tgt)
        return e8, rel_refs

    require(
        scan_callers(FN_TWIN_A) == ([(0x2ADD106, (0x2ADCE40, 0x2AE00F8)), (0x2CC15DE, (0x2CC1120, 0x2CC971B))], []),
        "twin A callers changed",
    )
    require(
        scan_callers(FN_TWIN_B) == ([(0x5646A27, (0x56467D0, 0x56471A8))], []),
        "twin B callers changed",
    )
    require(
        scan_callers(FN_EXACT_4468C20) == ([(0x3C12847, (0x3C12800, 0x3C12AF5))], []),
        "0x4468c20 callers changed",
    )
    require(
        scan_callers(FN_SCAN_4468E30) == ([
            (0x38C42BB, (0x38C40F0, 0x38C51EE)),
            (0x38C5217, (0x38C51F0, 0x38C56E4)),
            (0x38C5908, (0x38C56F0, 0x38C6589)),
            (0x3915D6D, (0x3915D30, 0x391601F)),
            (0x4468C51, (0x4468C20, 0x4468E26)),
        ], []),
        "0x4468e30 callers changed",
    )

    # Verify every ELF mutant against raw bytes + GNU objdump -d -Mintel for every .text mutant.
    objdump = shutil.which("objdump")
    require(objdump is not None, "GNU objdump not found on PATH")
    od_ver = subprocess.check_output([objdump, "--version"], text=True, stderr=subprocess.STDOUT)
    require("GNU objdump" in od_ver, "expected GNU objdump, got: %s" % od_ver.splitlines()[0])

    text_mut_n = 0
    rodata_mut_n = 0
    for kind, patch_va, old_b, new_b, anchor_va, expected_hex, desc in ELF_MUTANTS:
        expected_bytes = bytes.fromhex(expected_hex)
        got_bytes = raw_bytes(image, anchor_va, len(expected_bytes))
        require(got_bytes == expected_bytes,
                "ELF mutant bytes mismatch at %#x (%s): got %s" % (anchor_va, desc, got_bytes.hex()))
        require(image.blob[image.offset(patch_va)] == old_b,
                "ELF mutant patch byte mismatch at %#x (%s)" % (patch_va, desc))
        require(old_b != new_b, "ELF mutant is a no-op at %#x" % patch_va)
        if kind == "text":
            text_mut_n += 1
            out = subprocess.check_output(
                [
                    objdump, "-d", "-Mintel", "--insn-width=16",
                    "--start-address=%#x" % anchor_va,
                    "--stop-address=%#x" % (anchor_va + len(expected_bytes)),
                    str(x.BINARY),
                ],
                text=True,
                stderr=subprocess.DEVNULL,
            )
            prefix = "%x:" % anchor_va
            matched = [line for line in out.splitlines() if line.strip().startswith(prefix)]
            require(len(matched) == 1, "GNU objdump did not anchor instruction at %#x (%s)" % (anchor_va, desc))
            hex_tokens = " ".join("%02x" % b for b in expected_bytes)
            require(hex_tokens in matched[0], "GNU objdump bytes mismatch at %#x: %s" % (anchor_va, matched[0]))
        else:
            rodata_mut_n += 1

    return insn_counts, iso, text_mut_n, rodata_mut_n


def allowed_unvisited_offsets(insns: list[x.Insn], start_va: int) -> set[int]:
    """Exact set of the 107 statically-unreachable instruction offsets inside Twin A / Twin B."""
    in_ranges = (
        # 5 unvisited align NOPs (+0x385, +0x7e3, +0xa76 standalone; +0x778, +0x90d inside dead loops)
        {0x385, 0x778, 0x7E3, 0x90D, 0xA76}
        # Compiler-dead rdi == 0 check in u64::from_str (+0x44d: already skipped len==1 '+' at +0x37c)
        | {0x44D}
        # Compiler-dead len == 0 path at +0x578..+0x58d (empty path skipped at +0x36b before marker loop)
        | {0x578, 0x57E, 0x583, 0x588}
        # Compiler-dead completed-drop loop on completed.len == 0 (+0x766..+0x7b6)
        | {0x766, 0x76B, 0x76F, 0x776, 0x780, 0x784, 0x787, 0x789, 0x78D, 0x790, 0x792, 0x795, 0x797, 0x79A,
           0x7A6, 0x7AB, 0x7AF, 0x7B1}
        # Compiler-dead paths-element drop loop on paths.len == 0 (+0x8f8..+0x92a)
        | {0x8F8, 0x900, 0x904, 0x90B, 0x910, 0x914, 0x917, 0x919, 0x91D, 0x920, 0x922, 0x925, 0x927, 0x92A}
        # Compiler-dead outer.cap == 0 skip (+0xb4d) and empty completed at +0xb5e..+0xb6b
        | {0xB4D, 0xB5E, 0xB68, 0xB6B}
    )
    tail = {
        r.va - start_va
        for r in insns
        if (0xC61 <= r.va - start_va < 0xC70) or (0xCB6 <= r.va - start_va < 0xD8B)
    }
    return in_ranges | tail


def run_rust_mutants() -> list[str]:
    """Run all isolated Rust mutants in temporary copies (asserting rc == 101 AND test result: FAILED.)."""
    killed: list[str] = []
    copied_crates = {"node115-db", "node115-checkpoint-discovery", "node115-base"}
    with tempfile.TemporaryDirectory(prefix="re009-i3910-load-ckpt-mut-") as tmpdir:
        tmp = pathlib.Path(tmpdir)
        tmp_src = tmp / "src"
        tmp_src.mkdir()
        for entry in (ROOT / "src").iterdir():
            if entry.name in copied_crates:
                continue
            (tmp_src / entry.name).symlink_to(entry)
        for crate in copied_crates:
            shutil.copytree(
                ROOT / "src" / crate,
                tmp_src / crate,
                ignore=shutil.ignore_patterns("target"),
            )
        (tmp / "research").symlink_to(ROOT / "research")

        db_manifest = tmp_src / "node115-db" / "Cargo.toml"
        db_target = tmp / "target-db"

        def run_cargo() -> tuple[int, str]:
            proc = subprocess.run(
                [
                    "cargo", "test",
                    "--manifest-path", str(db_manifest),
                    "--offline", "--locked",
                    "--target-dir", str(db_target),
                    "--test", "load_latest_checkpoint_twins_115",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            return proc.returncode, proc.stdout

        rc, out = run_cargo()
        require(rc == 0 and "test result: ok." in out,
                "isolated node115-db baseline failed (rc=%d):\n%s" % (rc, out))

        for name, rel_path, target, replacement in RUST_MUTANTS:
            rs = tmp_src / rel_path
            orig = rs.read_text(encoding="utf-8")
            count = orig.count(target)
            require(count == 1, "Rust mutant %s target matched %d times in %s" % (name, count, rel_path))
            require(target != replacement, "Rust mutant %s is a no-op" % name)
            rs.write_text(orig.replace(target, replacement, 1), encoding="utf-8")
            try:
                rc, out = run_cargo()
            finally:
                rs.write_text(orig, encoding="utf-8")
            require(rc == 101 and "test result: FAILED." in out,
                    "Rust mutant %s survived or failed to compile (rc=%d):\n%s" % (name, rc, out))
            killed.append(name)

    return killed


def main() -> None:
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Verify vectors, model, ELF and Rust mutants (default)")
    mode.add_argument("--write", action="store_true", help="Write vectors.jsonl then verify everything")
    args = parser.parse_args()

    image = x.load_image(x.BINARY, SHA256)
    insn_counts, iso, text_mut_n, rodata_mut_n = verify_static(image)

    cases = build_cases()
    results: list[dict] = []
    seen_all: set[int] = set()
    total_steps_a = 0
    total_steps_b = 0

    for case in cases:
        res_a, seen_a, steps_a = TwinHarness(image, FN_TWIN_A, case).run()
        res_b, seen_b, steps_b = TwinHarness(image, FN_TWIN_B, case).run()
        expected = model_case(case)
        require(res_a == expected, "Twin A mismatch on %s:\n  actual:   %r\n  expected: %r" % (case["id"], res_a, expected))
        require(res_b == expected, "Twin B mismatch on %s:\n  actual:   %r\n  expected: %r" % (case["id"], res_b, expected))
        require(res_a == res_b, "Twin A vs Twin B divergence on %s" % case["id"])
        seen_all |= seen_a | seen_b
        total_steps_a += steps_a
        total_steps_b += steps_b
        results.append({"case": case, "expected": res_a})

    # Verify EXACT reachable non-pad/non-unwind instruction coverage on BOTH Twin A and Twin B
    # (exact set equality: every allowed unvisited offset is genuinely unvisited, and zero reachable insns missed),
    # plus 100% (23/23) coverage on native LimitedWriter::write_str (0x14cd3b0)!
    for entry_va in (FN_TWIN_A, FN_TWIN_B):
        s_va, e_va, fname = EXACT_FDES[entry_va]
        insns = x.decode_range(image, s_va, e_va)
        unvisited_offs = {r.va - s_va for r in insns if r.va not in seen_all}
        allowed_offs = allowed_unvisited_offsets(insns, s_va)
        require(
            unvisited_offs == allowed_offs,
            "unvisited insn set mismatch in %s (%#x): extra=%s missing=%s"
            % (
                fname,
                entry_va,
                [hex(o) for o in sorted(unvisited_offs - allowed_offs)],
                [hex(o) for o in sorted(allowed_offs - unvisited_offs)],
            ),
        )
    lw_s, lw_e, lw_name = EXACT_FDES[FN_LIMITED_WRITE_STR]
    lw_insns = x.decode_range(image, lw_s, lw_e)
    lw_unvis = [hex(r.va) for r in lw_insns if r.va not in seen_all]
    require(not lw_unvis, "unvisited insns in %s (%#x): %s" % (lw_name, FN_LIMITED_WRITE_STR, lw_unvis))

    # Caller-buffer poison independence across 0x00 and 0xCC vs 0xA5 on BOTH twins.
    for poison_byte in (0x00, 0xCC):
        for row in results:
            got_a, _, _ = TwinHarness(image, FN_TWIN_A, row["case"], out_fill=poison_byte).run()
            got_b, _, _ = TwinHarness(image, FN_TWIN_B, row["case"], out_fill=poison_byte).run()
            require(got_a == row["expected"], "Twin A poison 0x%02x changed outcome on %s" % (poison_byte, row["case"]["id"]))
            require(got_b == row["expected"], "Twin B poison 0x%02x changed outcome on %s" % (poison_byte, row["case"]["id"]))

    # Write / verify vectors.jsonl.
    jsonl_lines = [json.dumps(row, sort_keys=True, separators=(",", ":")) for row in results]
    jsonl_bytes = ("\n".join(jsonl_lines) + "\n").encode("utf-8")
    vectors_path = HERE / "vectors.jsonl"
    if args.write:
        vectors_path.write_bytes(jsonl_bytes)
    require(vectors_path.is_file(), "missing vectors.jsonl (run with --write first)")
    require(vectors_path.read_bytes() == jsonl_bytes, "vectors.jsonl differs from fresh #115 emulation")
    vectors_sha = hashlib.sha256(jsonl_bytes).hexdigest()

    # Surgical ELF mutants: MUST be killed purely semantically (fault_kills == 0).
    elf_killed: list[tuple[int, str, str]] = []
    fault_kills = 0
    for _kind, patch_va, _old_b, new_b, _anchor_va, _hex, desc in ELF_MUTANTS:
        patch = {patch_va: new_b}
        killed_by = None
        twins_to_run = (FN_TWIN_A,) if desc.startswith("twinA_") else (
            (FN_TWIN_B,) if desc.startswith("twinB_") else (FN_TWIN_A, FN_TWIN_B)
        )
        for row in results:
            for entry_va in twins_to_run:
                try:
                    got, _, _ = TwinHarness(image, entry_va, row["case"], patches=patch).run()
                except (x.Halt, x.Panicked, x.EvidenceError):
                    fault_kills += 1
                    raise x.EvidenceError("ELF mutant %#x (%s) caused fault kill on %s" % (patch_va, desc, row["case"]["id"]))
                if got != row["expected"]:
                    tag = "A" if entry_va == FN_TWIN_A else "B"
                    killed_by = f"{row['case']['id']}[{tag}]"
                    break
            if killed_by is not None:
                break
        require(killed_by is not None, "ELF mutant survived at %#x (%s)" % (patch_va, desc))
        elf_killed.append((patch_va, desc, killed_by))
    require(fault_kills == 0, "expected fault_kills == 0, got %d" % fault_kills)

    # Isolated Rust mutants.
    rust_killed = run_rust_mutants()

    total_insns, ident_insns, same_rel_insns, twin_rel_insns = iso
    print("target: artifacts/node/115/hl-node sha256=%s" % SHA256)
    print("exact_fdes: %d/%d verified (x86_115 + GNU readelf)" % (len(EXACT_FDES), len(EXACT_FDES)))
    print("twin_isomorphism: 0x25d3f20 vs 0x59ffa30 bytes=3467/3467 insns=%d/%d identical=%d same_target_reloc=%d twin_target_reloc=%d other_diff=0 direct_calls=14(9_distinct)"
          % (total_insns, total_insns, ident_insns, same_rel_insns, twin_rel_insns))
    print("anchors: relative_slots=%d/%d glob_dat=%d/%d rodata=%d/%d locations=%d/%d"
          % (len(RELATIVE_SLOTS), len(RELATIVE_SLOTS), len(GLOB_DAT_SLOTS), len(GLOB_DAT_SLOTS),
             len(PINNED_RODATA), len(PINNED_RODATA), len(PINNED_LOCATIONS), len(PINNED_LOCATIONS)))
    print("vectors: %d (both twins = %d runs), steps_a=%d, steps_b=%d, sha256=%s"
          % (len(results), 2 * len(results), total_steps_a, total_steps_b, vectors_sha))
    print("out_poison_independence: %d/%d vectors identical across 0xA5/0x00/0xCC on BOTH twins"
          % (len(results), len(results)))
    for entry in (FN_TWIN_A, FN_TWIN_B, FN_MARKER_PATH, FN_A_RSPLIT, FN_B_RSPLIT,
                  FN_A_FMT_LIMITED, FN_B_FMT_LIMITED, FN_LIMITED_WRITE_STR):
        start, end, name = EXACT_FDES[entry]
        hit = sum(1 for va in seen_all if start <= va < end)
        print("coverage: %#x %s %d/%d insns (%d B)" % (entry, name, hit, insn_counts[entry], end - start))
    print("elf_mutants: %d/%d KILLED (semantic_only=%d/%d, fault_kills=%d, objdump_verified=%d/%d, rodata=%d/%d)"
          % (len(elf_killed), len(ELF_MUTANTS), len(elf_killed), len(ELF_MUTANTS), fault_kills,
             text_mut_n, text_mut_n, rodata_mut_n, rodata_mut_n))
    for patch_va, desc, killed_by in elf_killed:
        print("  elf_mutant %#x KILLED by %s (%s)" % (patch_va, killed_by, desc))
    print("rust_mutants: %d/%d KILLED (rc=101, test result: FAILED.)" % (len(rust_killed), len(RUST_MUTANTS)))
    for name in rust_killed:
        print("  rust_mutant %s KILLED" % name)
    print("STATUS: PASS")


if __name__ == "__main__":
    main()
