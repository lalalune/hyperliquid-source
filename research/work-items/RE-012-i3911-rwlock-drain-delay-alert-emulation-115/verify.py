#!/usr/bin/env python3
"""RE-012 #3911: Offline #115 emulation and parity closure for the Profiled
RwLock Drain, Delay Report & Alert-Config Trio (2,958 B combined) in
src/net-utils via tools/x86_115.py.

Never executes the captured ELF binary; reads and interprets pinned #115 bytes
offline only. Primary targets (exact .eh_frame [start, end) FDEs):
  - 0x47718a0..0x4771db9 (1,305 B, 289 insns): rwlock_drain (cadence + drain + DailyLiner + flush)
  - 0x47744e0..0x47747f7 (  791 B, 203 insns): delay_report_frame (JSON tuple + L1Map + LF writer)
  - 0x4773b90..0x4773eee (  862 B, 205 insns): alert_savep (/dev/null + .rmp/JSON + ensure_dirs + stage)

Usage:
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu \\
      research/work-items/RE-012-i3911-rwlock-drain-delay-alert-emulation-115/verify.py --check
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu \\
      research/work-items/RE-012-i3911-rwlock-drain-delay-alert-emulation-115/verify.py --write
"""

if not __debug__:
    raise SystemExit("verify.py requires assertions enabled (do not run with python3 -O)")

import argparse
import datetime
import hashlib
import json
import math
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

# Target FDEs (3 targets, 2,958 B combined).
FN_DRAIN = 0x47718A0
FN_FRAME = 0x47744E0
FN_SAVEP = 0x4773B90

# Native companion FDEs executed directly inside the x86_115 emulator.
FN_DELAY_TABLE_BUILD = 0x476BE20
FN_DELAY_TABLE_COLLECT = 0x477CB30
FN_DELAY_TABLE_COLLAPSE = 0x477C6B0
FN_SORT_SMALL = 0x4768DA0
FN_SORT_LARGE = 0x476CBD0
FN_SORT_LARGE_INNER = 0x47865B0
FN_L1MAP_FROM_VEC_LARGE = 0x4765CF0
FN_BTREE_FROM_SORTED = 0x475F990
FN_BTREE_SUB = 0x475CAD0
FN_BTREE_BUILD_SUB = 0x4766020
FN_BTREE_BUILD_SUB2 = 0x477BBD0
FN_BTREE_SUB2 = 0x476BB20
FN_L1MAP_FROM_VEC_SMALL = 0x476B700
FN_DEQUE_FROM_VEC = 0x476A1F0
FN_BTREE_INTO_ITER_NEXT = 0x4766510
FN_TIMESTAMP_SER = 0x4779470
FN_TIMESTAMP_FMT = 0x4779250
FN_DELAY_MAP_SER = 0x4776230
FN_WRITER_DELAY_SER = 0x4771750
FN_JSON_ESCAPE_STR = 0x4778320
FN_JSON_WRITE_U64 = 0x4777AD0
FN_ITOA_WRITE_U64 = 0x4779320
FN_JSON_WRITE_F64 = 0x47781A0
FN_JSON_SER_F64 = 0x4774EB0
FN_JSON_ERR_DROP = 0x4775060
FN_VEC_RESERVE_A = 0x4787E90
FN_FINISH_GROW_A = 0x4787DA0
FN_VEC_RESERVE_B = 0x14CAC50
FN_FINISH_GROW_B = 0x14CAB60
FN_PATH_NEXT_BACK = 0x5CAB560
FN_PATH_HELPER = 0x5C8E790
FN_RMP_WRITE_MAP_LEN = 0x477BE60
FN_RMP_WRITE_STR = 0x4778560
FN_RMP_WRITE_STR_SLOW = 0x477BD40
FN_RMP_WRITE_UINT = 0x47789C0
FN_ALERT_JSON_SER = 0x4783F20
FN_ALERT_JSON_ENTRY = 0x4777CC0
FN_SAVEP_JSON_ERR = 0x4773EF0
FN_SAVEP_RMP_ERR = 0x4773FC0
FN_STR_REF_FMT = 0x47735C0

# Documented ABI leaf boundaries (exact FDEs verified statically + checked at ABI boundary).
FN_UTC_NOW = 0x1629690
FN_CADENCE_TICK = 0x154CE40
FN_SELECT_BUCKET = 0x1546570
FN_RW_OPEN = 0x14C3B30
FN_RW_DROP = 0x4770570
FN_RW_WRITE_RECORD = 0x14C37F0
FN_RW_ENSURE_WRITER = 0x14C3950
FN_BUFWRITER_FLUSH = 0x1533E80
FN_IO_ERR_DROP = 0x14C4D00
FN_CODELOC_FMT = 0x1508B00
FN_EQ_IGNORE_ASCII_CASE = 0x159FCA0
FN_ENSURE_DIRS = 0x15020F0
FN_WRITE_BYTES_TO_FILE = 0x15024A0
FN_F64_FORMAT = 0x5D0E4C0
FN_JSON_ERR_IO = 0x5C54780
FN_ANYHOW_FMT_ERR = 0x4775F40

TARGET_FDES = {
    FN_DRAIN: (0x47718A0, 0x4771DB9, "rwlock_drain"),
    FN_FRAME: (0x47744E0, 0x47747F7, "delay_report_frame"),
    FN_SAVEP: (0x4773B90, 0x4773EEE, "alert_savep"),
}

HELPER_FDES = {
    FN_DELAY_TABLE_BUILD: (0x476BE20, 0x476BF6C, "delay_table_build"),
    FN_DELAY_TABLE_COLLECT: (0x477CB30, 0x477D22C, "delay_table_collect"),
    FN_DELAY_TABLE_COLLAPSE: (0x477C6B0, 0x477C872, "delay_table_collapse"),
    FN_SORT_SMALL: (0x4768DA0, 0x4768EF1, "sort_small"),
    FN_SORT_LARGE: (0x476CBD0, 0x476CCE5, "sort_large"),
    FN_SORT_LARGE_INNER: (0x47865B0, 0x4786D73, "sort_large_inner"),
    0x476E8A0: (0x476E8A0, 0x476F002, "sort_drift_merge"),
    0x4769970: (0x4769970, 0x4769EEB, "sort_merge_runs"),
    0x4768230: (0x4768230, 0x4768422, "sort_insert_tail"),
    0x4767760: (0x4767760, 0x47678AC, "sort_shift_merge"),
    0x476CAB0: (0x476CAB0, 0x476CBC5, "sort_large_b"),
    0x4786D80: (0x4786D80, 0x4787543, "sort_large_b_inner"),
    FN_L1MAP_FROM_VEC_LARGE: (0x4765CF0, 0x4765E67, "l1map_from_vec_large"),
    FN_BTREE_FROM_SORTED: (0x475F990, 0x4760335, "btree_from_sorted"),
    FN_BTREE_SUB: (0x475CAD0, 0x475CB83, "btree_sub"),
    FN_BTREE_BUILD_SUB: (0x4766020, 0x476609C, "btree_build_sub"),
    FN_BTREE_BUILD_SUB2: (0x477BBD0, 0x477BD38, "btree_build_sub2"),
    FN_BTREE_SUB2: (0x476BB20, 0x476BBAF, "btree_sub2"),
    FN_L1MAP_FROM_VEC_SMALL: (0x476B700, 0x476B878, "l1map_from_vec_small"),
    FN_DEQUE_FROM_VEC: (0x476A1F0, 0x476A284, "deque_from_vec"),
    FN_BTREE_INTO_ITER_NEXT: (0x4766510, 0x47668BA, "btreemap_into_iter_next"),
    FN_TIMESTAMP_SER: (0x4779470, 0x47795C0, "timestamp_ser"),
    FN_TIMESTAMP_FMT: (0x4779250, 0x477931E, "timestamp_fmt"),
    FN_DELAY_MAP_SER: (0x4776230, 0x4776DDC, "delay_map_ser"),
    FN_WRITER_DELAY_SER: (0x4771750, 0x4771896, "writer_delay_ser"),
    FN_JSON_ESCAPE_STR: (0x4778320, 0x4778548, "json_escape_str"),
    FN_JSON_WRITE_U64: (0x4777AD0, 0x4777CBC, "json_write_u64"),
    FN_ITOA_WRITE_U64: (0x4779320, 0x4779462, "itoa_write_u64"),
    FN_JSON_WRITE_F64: (0x47781A0, 0x4778320, "json_write_f64"),
    FN_JSON_SER_F64: (0x4774EB0, 0x4774F96, "json_ser_f64"),
    FN_JSON_ERR_DROP: (0x4775060, 0x4775131, "json_err_drop"),
    FN_VEC_RESERVE_A: (0x4787E90, 0x4787F1E, "vec_reserve_a"),
    FN_FINISH_GROW_A: (0x4787DA0, 0x4787E89, "finish_grow_a"),
    FN_VEC_RESERVE_B: (0x14CAC50, 0x14CACDE, "vec_reserve_b"),
    FN_FINISH_GROW_B: (0x14CAB60, 0x14CAC49, "finish_grow_b"),
    FN_PATH_NEXT_BACK: (0x5CAB560, 0x5CAB971, "path_components_next_back"),
    FN_PATH_HELPER: (0x5C8E790, 0x5C8E8B3, "path_helper"),
    FN_RMP_WRITE_MAP_LEN: (0x477BE60, 0x477C267, "rmp_write_map_len"),
    FN_RMP_WRITE_STR: (0x4778560, 0x47789BD, "rmp_write_str"),
    FN_RMP_WRITE_STR_SLOW: (0x477BD40, 0x477BE51, "rmp_write_str_slow"),
    FN_RMP_WRITE_UINT: (0x47789C0, 0x477916E, "rmp_write_uint"),
    FN_ALERT_JSON_SER: (0x4783F20, 0x4784126, "alert_json_ser"),
    FN_ALERT_JSON_ENTRY: (0x4777CC0, 0x4778199, "alert_json_entry"),
    FN_SAVEP_JSON_ERR: (0x4773EF0, 0x4773FB6, "savep_json_err"),
    FN_SAVEP_RMP_ERR: (0x4773FC0, 0x4774079, "savep_rmp_err"),
    FN_STR_REF_FMT: (0x47735C0, 0x47735D3, "str_ref_fmt"),
}

LEAF_FDES = {
    FN_UTC_NOW: (0x1629690, 0x1629795, "utc_now"),
    FN_CADENCE_TICK: (0x154CE40, 0x154CFE0, "cadence_tick"),
    FN_SELECT_BUCKET: (0x1546570, 0x15466F3, "select_bucket"),
    FN_RW_OPEN: (0x14C3B30, 0x14C3C86, "record_writer_open"),
    FN_RW_DROP: (0x4770570, 0x4770645, "record_writer_drop"),
    FN_RW_WRITE_RECORD: (0x14C37F0, 0x14C389B, "record_writer_write_record"),
    FN_RW_ENSURE_WRITER: (0x14C3950, 0x14C3AB2, "record_writer_ensure_writer"),
    FN_BUFWRITER_FLUSH: (0x1533E80, 0x1533FDA, "bufwriter_flush"),
    FN_IO_ERR_DROP: (0x14C4D00, 0x14C4DD1, "io_err_drop"),
    FN_CODELOC_FMT: (0x1508B00, 0x1508DFF, "codeloc_fmt"),
    FN_EQ_IGNORE_ASCII_CASE: (0x159FCA0, 0x159FDE1, "eq_ignore_ascii_case"),
    FN_ENSURE_DIRS: (0x15020F0, 0x15021C2, "ensure_dirs"),
    FN_WRITE_BYTES_TO_FILE: (0x15024A0, 0x15026D1, "write_bytes_to_file"),
    FN_F64_FORMAT: (0x5D0E4C0, 0x5D0E871, "f64_format"),
    FN_JSON_ERR_IO: (0x5C54780, 0x5C547F8, "json_err_io"),
    FN_ANYHOW_FMT_ERR: (0x4775F40, 0x4775F7A, "anyhow_fmt_err"),
}

ALL_FDES = {**TARGET_FDES, **HELPER_FDES, **LEAF_FDES}

# Pinned R_X86_64_RELATIVE GOT & data slots.
SLOT_MALLOC = 0x64DF480
SLOT_CAP_OVERFLOW = 0x64DF490
SLOT_ALLOC_ERR = 0x64DF498
SLOT_DEALLOC = 0x64DF4A0
SLOT_PANIC_CLEANUP = 0x64DF4C0
SLOT_RALLOCX = 0x64DF580
SLOT_REALLOC = 0x64DF588
SLOT_MALLOCX = 0x64DF590
SLOT_FMT_FORMAT = 0x64DF6E8
SLOT_FMT_WRITE = 0x64DF6F0
SLOT_CADENCE_TICK = 0x64E0008
SLOT_RW_OPEN = 0x64E0020
SLOT_ENSURE_DIRS = 0x64E0028
SLOT_JSON_ERR_FMT = 0x64E01A8
SLOT_PATH_NEXT_BACK = 0x64E0938
SLOT_UTC_NOW = 0x64E0990
SLOT_WRITE_BYTES = 0x64E09E8
SLOT_RMP_ERR_FMT = 0x64E0A48
SLOT_CODELOC_FMT = 0x64E0B00
SLOT_SELECT_BUCKET = 0x64E0F80
SLOT_EXTRA_FLUSH = 0x64E0F88
SLOT_JSON_ERR_IO = 0x64E13C8
SLOT_F64_FORMAT = 0x64E13D0
SLOT_SORT_LARGE = 0x64EB170
SLOT_EMPTY_TABLE_CTRL = 0x64965A8
SLOT_DRAIN_REF = 0x64E70A0

RELATIVE_SLOTS = {
    SLOT_MALLOC: 0x6355830,
    SLOT_CAP_OVERFLOW: 0x141E251,
    SLOT_ALLOC_ERR: 0x141E264,
    SLOT_DEALLOC: 0x635DE30,
    SLOT_PANIC_CLEANUP: 0x1680CAB,
    SLOT_RALLOCX: 0x635A790,
    SLOT_REALLOC: 0x635A7A0,
    SLOT_MALLOCX: 0x63577F0,
    SLOT_FMT_FORMAT: 0x141E3A0,
    SLOT_FMT_WRITE: 0x1680500,
    SLOT_CADENCE_TICK: FN_CADENCE_TICK,
    SLOT_RW_OPEN: FN_RW_OPEN,
    SLOT_ENSURE_DIRS: FN_ENSURE_DIRS,
    SLOT_JSON_ERR_FMT: 0x5C54B60,
    SLOT_PATH_NEXT_BACK: FN_PATH_NEXT_BACK,
    SLOT_UTC_NOW: FN_UTC_NOW,
    SLOT_WRITE_BYTES: FN_WRITE_BYTES_TO_FILE,
    SLOT_RMP_ERR_FMT: 0x5C3F000,
    SLOT_CODELOC_FMT: FN_CODELOC_FMT,
    SLOT_SELECT_BUCKET: FN_SELECT_BUCKET,
    SLOT_EXTRA_FLUSH: 0x64FFE50,
    SLOT_JSON_ERR_IO: FN_JSON_ERR_IO,
    SLOT_F64_FORMAT: FN_F64_FORMAT,
    SLOT_SORT_LARGE: FN_SORT_LARGE,
    0x64EB150: 0x476CAB0,
    SLOT_EMPTY_TABLE_CTRL: 0x450150,
    SLOT_DRAIN_REF: FN_DRAIN,
}

# Pinned R_X86_64_GLOB_DAT libc slots.
SLOT_MEMCPY = 0x64DF508
SLOT_MEMMOVE = 0x64DF568
SLOT_BCMP = 0x64DF9F8
SLOT_MEMCMP = 0x64DFB50
GLOB_DAT_SLOTS = {
    SLOT_MEMCPY: "memcpy",
    SLOT_MEMMOVE: "memmove",
    SLOT_BCMP: "bcmp",
    SLOT_MEMCMP: "memcmp",
}

# Synthetic call targets for libc GLOB_DAT slots loaded into registers (e.g. mov rbp, [0x64df508]).
STUB_MEMCPY = 0x70000100
STUB_MEMMOVE = 0x70000110
STUB_BCMP = 0x70000120
STUB_MEMCMP = 0x70000130
GLOB_STUB_ADDRS = {
    SLOT_MEMCPY: STUB_MEMCPY,
    SLOT_MEMMOVE: STUB_MEMMOVE,
    SLOT_BCMP: STUB_BCMP,
    SLOT_MEMCMP: STUB_MEMCMP,
}

# Pinned .rodata anchors.
VA_EMPTY_CTRL = 0x450150
VA_STR_RMP = 0x4659E5
VA_STR_KEY_N = 0x7E1447
VA_STR_KEY_TOTAL = 0x7E1448
VA_STR_KEY_MAX = 0x7E144D
VA_STR_INDENT = 0x7E1594
VA_STR_THRESHOLD_KEY = 0x7E1C4F
VA_TMPL_SAVEP_ERR = 0x44E417

PINNED_RODATA_BYTES = {
    VA_EMPTY_CTRL: b"\xff" * 16,
    VA_STR_RMP: b"rmp",
    VA_STR_KEY_N: b"n",
    VA_STR_KEY_TOTAL: b"total",
    VA_STR_KEY_MAX: b"max",
    VA_STR_INDENT: b"  ",
    VA_STR_THRESHOLD_KEY: b"bucket_limit_mult_threshold",
    VA_TMPL_SAVEP_ERR: b"\x06savep \xc0\x02: \xc0\x00",
}

# Pinned Location anchors.
PINNED_LOCATIONS = {
    0x6496CC0: ("/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs", 641, 42),
    0x6497608: ("/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs", 2022, 9),
    0x64975F0: ("/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs", 2032, 9),
    0x6496C90: ("/home/ubuntu/hl/code_Mainnet/z_vendor/itoa/src/lib.rs", 224, 1),
}

MAP_BTREE_TAG = 1 << 63
RW_NONE_NICHE = 1 << 63
LEAF_NODE_SIZE = 0x220
INTERNAL_NODE_SIZE = 0x280
CALLER_LOC_SENTINEL = 0x7711223344556677
IO_ERR_SENTINEL = 0x77AA0010
ENSURE_ERR_SENTINEL = 0x77BB0020
STAGE_ERR_SENTINEL = 0x77CC0030
ANYHOW_ERR_BASE = 0x77DD0000
BUF_WRITER_SENTINEL = 0x77EE0040

# Surgical ELF mutants: every mutant is verified against raw ELF bytes AND GNU objdump
# (for .text) and MUST be killed purely semantically (fault_kills == 0).
# (kind, patch_va, old_byte, new_byte, anchor_va, expected_hex, description)
ELF_MUTANTS = [
    # --- Target 1: 0x47718a0 (rwlock_drain) ---
    ("text", 0x47718E0, 0x95, 0x94, 0x47718DF, "0f95c2", "0x47718a0 items!=0 setne->sete"),
    ("text", 0x47718E6, 0x01, 0x02, 0x47718E4, "80fa01", "0x47718a0 drain gate cmp dl,1->2"),
    ("text", 0x47718E8, 0x85, 0x84, 0x47718E7, "0f85fe030000", "0x47718a0 drain gate jne->je"),
    ("text", 0x4771A09, 0x75, 0x74, 0x4771A09, "7524", "0x47718a0 stream Some vs None jne->je"),
    ("text", 0x4771A37, 0x84, 0x85, 0x4771A36, "0f8490000000", "0x47718a0 rotation None skip je->jne"),
    ("text", 0x4771B14, 0x00, 0x01, 0x4771B0E, "80bbaa00000000", "0x47718a0 extra_flush cmp 0->1"),
    ("text", 0x4771B15, 0x74, 0x75, 0x4771B15, "7437", "0x47718a0 extra_flush local gate je->jne"),
    ("text", 0x4771B23, 0x74, 0x75, 0x4771B23, "7429", "0x47718a0 EXTRA_FLUSH global gate je->jne"),
    ("text", 0x4771B3D, 0x74, 0x75, 0x4771B3D, "740f", "0x47718a0 flush err drop check je->jne"),
    # --- Target 2: 0x47744e0 (delay_report_frame) ---
    ("text", 0x4774521, 0x5B, 0x7B, 0x477451F, "c6005b", "0x47744e0 outer JSON open '[' -> '{'"),
    ("text", 0x477455A, 0x2C, 0x3A, 0x4774557, "c604302c", "0x47744e0 tuple separator ',' -> ':'"),
    ("text", 0x477456D, 0x71, 0x70, 0x477456D, "7127", "0x47744e0 L1Map Small/Large jno->jo"),
    ("text", 0x4774527, 0x01, 0x00, 0x4774522, "48c744241801000000", "0x47744e0 initial '[' len 1->0"),
    ("text", 0x477459E, 0x74, 0x75, 0x477459E, "7429", "0x47744e0 Small empty len==0 je->jne"),
    ("text", 0x477463F, 0x74, 0x75, 0x477463F, "7461", "0x47744e0 map ser ok check je->jne"),
    ("text", 0x47746C4, 0x5D, 0x7D, 0x47746C1, "c604315d", "0x47744e0 outer JSON close ']' -> '}'"),
    ("text", 0x477470F, 0x0A, 0x0D, 0x477470B, "41c604070a", "0x47744e0 line terminator LF -> CR"),
    ("text", 0x47762AA, 0x5B, 0x7B, 0x47762A7, "c604305b", "0x4776230 delay seq open '[' -> '{'"),
    ("text", 0x4776634, 0x2C, 0x3A, 0x4776631, "c604302c", "0x4776230 delay tuple sep ',' -> ':'"),
    # --- Target 3: 0x4773b90 (alert_savep) ---
    ("text", 0x4773BC0, 0x09, 0x0A, 0x4773BBD, "4883fa09", "0x4773b90 /dev/null len cmp 9->10"),
    ("text", 0x4773BD8, 0x6C, 0x6D, 0x4773BD5, "4883f16c", "0x4773b90 /dev/null byte[8] 'l'->'m'"),
    ("text", 0x4773C29, 0x09, 0x08, 0x4773C25, "807c245009", "0x4773b90 Component::Normal tag 9->8"),
    ("text", 0x4773C73, 0x2E, 0x2D, 0x4773C70, "8079fe2e", "0x4773b90 extension dot '.' -> '-'"),
    ("text", 0x4773C7D, 0x84, 0x85, 0x4773C7C, "0f84c5000000", "0x4773b90 dotfile leading-dot skip je->jne"),
    ("text", 0x4773C90, 0x03, 0x02, 0x4773C8F, "b903000000", "0x4773b90 rmp ext len mov ecx,3->2"),
    ("text", 0x4773C9C, 0x84, 0x85, 0x4773C9B, "0f84a6000000", "0x4773b90 eq_ignore_ascii_case je->jne"),
    ("text", 0x4773CDA, 0x01, 0x02, 0x4773CD9, "ba01000000", "0x4773b90 rmp fixmap len 1->2"),
    ("text", 0x4773CF7, 0x74, 0x75, 0x4773CF7, "741e", "0x4773b90 rmp named-field key skip je->jne"),
    ("text", 0x4773D04, 0x1B, 0x1A, 0x4773D03, "ba1b000000", "0x4773b90 rmp key len 27->26"),
    ("text", 0x4773D88, 0x02, 0x01, 0x4773D83, "48c744242002000000", "0x4773b90 pretty JSON indent len 2->1"),
    ("text", 0x4773DD5, 0x75, 0x74, 0x4773DD5, "7515", "0x4773b90 ensure_dirs err branch jne->je"),
    # --- Pinned .rodata anchors ---
    ("rodata", VA_STR_KEY_N, 0x6E, 0x6D, VA_STR_KEY_N, "6e", "rodata WriterDelay key 'n'->'m'"),
    ("rodata", VA_STR_KEY_TOTAL, 0x74, 0x54, VA_STR_KEY_TOTAL, "746f74616c", "rodata WriterDelay key 'total'->'Total'"),
    ("rodata", VA_STR_KEY_MAX, 0x6D, 0x4D, VA_STR_KEY_MAX, "6d6178", "rodata WriterDelay key 'max'->'Max'"),
    ("rodata", VA_STR_RMP, 0x72, 0x73, VA_STR_RMP, "726d70", "rodata ext literal 'rmp'->'smp'"),
    ("rodata", VA_STR_THRESHOLD_KEY, 0x62, 0x42, VA_STR_THRESHOLD_KEY, "6275636b6574", "rodata AlertConfig key 'bucket...'->'Bucket...'"),
]

# Isolated Rust mutants across drain.rs, report.rs, rw_lock.rs, and rate_config/file.rs.
# (file_rel_path, feature_args, test_filter, name, target, replacement)
RUST_MUTANTS = [
    ("src/rw_lock/drain.rs", ["--features", "tcp-reports,rate-files"],
     ["--test", "rwlock_drain_delay_alert_emulation_115"],
     "drain_skip_tick_when_empty",
     "let due = self.cadence.tick(Sample(*now));\n        if due && !self.by_reader.is_empty() {",
     "if !self.by_reader.is_empty() && self.cadence.tick(Sample(*now)) {"),
    ("src/rw_lock/drain.rs", ["--features", "tcp-reports,rate-files"],
     ["--test", "rwlock_drain_delay_alert_emulation_115"],
     "drain_ignore_due_flag",
     "if due && !self.by_reader.is_empty() {",
     "if !self.by_reader.is_empty() {"),
    ("src/rw_lock/drain.rs", ["--features", "tcp-reports,rate-files"],
     ["--test", "rwlock_drain_delay_alert_emulation_115"],
     "drain_reuse_first_now",
     "let second_now = now();\n        crate::write_delay_report(&mut self.liner, second_now, drained);",
     "let _ = &mut now;\n        crate::write_delay_report(&mut self.liner, first_now, drained);"),
    ("src/rw_lock/drain.rs", ["--features", "tcp-reports,rate-files"],
     ["--test", "rwlock_drain_delay_alert_emulation_115"],
     "drain_clone_instead_of_take",
     "Some(std::mem::take(&mut self.by_reader))",
     "Some(self.by_reader.clone())"),
    ("src/rw_lock/report.rs", ["--features", "tcp-reports,rate-files"],
     ["--test", "rwlock_drain_delay_alert_emulation_115"],
     "report_collect_map_regression",
     "serializer.collect_seq(entries.map(|(key, value)| (key.as_str(), value)))",
     "serializer.collect_map(entries.map(|(key, value)| (key.as_str(), value)))"),
    ("src/rw_lock/report.rs", ["--features", "tcp-reports,rate-files"],
     ["--test", "rwlock_drain_delay_alert_emulation_115"],
     "report_field_name_n",
     'state.serialize_field("n", &self.count)?;',
     'state.serialize_field("count", &self.count)?;'),
    ("src/rw_lock/report.rs", ["--features", "tcp-reports,rate-files"],
     ["--test", "rwlock_drain_delay_alert_emulation_115"],
     "report_field_name_total",
     'state.serialize_field("total", &self.total_seconds)?;',
     'state.serialize_field("Total", &self.total_seconds)?;'),
    ("src/rw_lock/report.rs", ["--features", "tcp-reports,rate-files"],
     ["--test", "rwlock_drain_delay_alert_emulation_115"],
     "report_field_name_max",
     'state.serialize_field("max", &self.max_seconds)?;',
     'state.serialize_field("Max", &self.max_seconds)?;'),
    ("src/rw_lock/report.rs", ["--features", "tcp-reports,rate-files"],
     ["--test", "rwlock_drain_delay_alert_emulation_115"],
     "report_swap_total_and_max",
     'state.serialize_field("total", &self.total_seconds)?;\n        state.serialize_field("max", &self.max_seconds)?;',
     'state.serialize_field("total", &self.max_seconds)?;\n        state.serialize_field("max", &self.total_seconds)?;'),
    ("src/rw_lock.rs", ["--features", "tcp-reports,rate-files"],
     ["--test", "rwlock_drain_delay_alert_emulation_115"],
     "rwlock_caller_slash_not_replaced",
     'Self::Caller(CodeLocation { fln, line }) => format!("{fln}:{line}").replace(\'/\', ":"),',
     'Self::Caller(CodeLocation { fln, line }) => format!("{fln}:{line}"),'),
    ("src/rw_lock.rs", ["--features", "tcp-reports,rate-files"],
     ["--test", "rwlock_drain_delay_alert_emulation_115"],
     "rwlock_collapse_keep_first",
     "std::mem::swap(incoming, retained);\n        true",
     "let _ = (incoming, retained);\n        true"),
    ("src/rate_config/file.rs", ["--features", "tcp-reports,rate-files"],
     ["--test", "rwlock_drain_delay_alert_emulation_115"],
     "savep_skip_dev_null_disabled",
     'if path == "/dev/null" {\n        return Ok(());\n    }',
     'if path == "/dev/nulx" {\n        return Ok(());\n    }'),
    ("src/rate_config/file.rs", ["--features", "tcp-reports,rate-files"],
     ["--test", "rwlock_drain_delay_alert_emulation_115"],
     "savep_case_sensitive_rmp",
     '.is_some_and(|ext| ext.eq_ignore_ascii_case("rmp"))',
     '.is_some_and(|ext| ext == "rmp")'),
    ("src/rate_config/file.rs", ["--features", "tcp-reports,rate-files"],
     ["--test", "rwlock_drain_delay_alert_emulation_115"],
     "savep_rmp_unnamed_vec",
     'rmp_serde::to_vec_named(value).map_err(|err| anyhow!("savep {path}: {err}"))?',
     'rmp_serde::to_vec(value).map_err(|err| anyhow!("savep {path}: {err}"))?'),
    ("src/rate_config/file.rs", ["--features", "tcp-reports,rate-files"],
     ["--test", "rwlock_drain_delay_alert_emulation_115"],
     "savep_compact_json_instead_of_pretty",
     'serde_json::to_vec_pretty(value).map_err(|err| anyhow!("savep {path}: {err}"))?',
     'serde_json::to_vec(value).map_err(|err| anyhow!("savep {path}: {err}"))?'),
    ("src/rate_config/file.rs", ["--features", "tcp-reports,rate-files"],
     ["--test", "rwlock_drain_delay_alert_emulation_115"],
     "savep_rmp_error_prefix_dropped",
     'rmp_serde::to_vec_named(value).map_err(|err| anyhow!("savep {path}: {err}"))?',
     'rmp_serde::to_vec_named(value).map_err(|err| anyhow!("{path}: {err}"))?'),
    ("src/rate_config/file.rs", ["--features", "tcp-reports,rate-files"],
     ["--test", "rwlock_drain_delay_alert_emulation_115"],
     "savep_json_error_prefix_dropped",
     'serde_json::to_vec_pretty(value).map_err(|err| anyhow!("savep {path}: {err}"))?',
     'serde_json::to_vec_pretty(value).map_err(|err| anyhow!("{path}: {err}"))?'),
]


def require(cond: bool, msg: str) -> None:
    if type(cond) is not bool:
        raise TypeError("require() expects exact bool, got %s: %r" % (type(cond).__name__, msg))
    if type(msg) is not str or not msg:
        raise TypeError("require() expects non-empty exact str message")
    if not cond:
        raise AssertionError(msg)


def raw_bytes(image: x.Image, va: int, count: int) -> bytes:
    off = image.offset(va)
    return bytes(image.blob[off : off + count])


def f64_bits(val: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", val))[0]


def bits_to_f64(bits: int) -> float:
    return struct.unpack("<d", struct.pack("<Q", bits & 0xFFFFFFFFFFFFFFFF))[0]


def format_serde_json_f64(bits: int) -> str:
    """Format a finite IEEE-754 f64 identically to #115 serde_json (zmij 1.0.23 shortest decimal)."""
    val = bits_to_f64(bits)
    require(math.isfinite(val), "non-finite f64 reached finite formatter: %#x" % bits)
    if val == 0.0:
        return "-0.0" if (bits >> 63) else "0.0"
    return repr(val)


def encode_ymdf(year: int, month: int, day: int) -> int:
    """Encode chrono 0.4.38 NaiveDate ymdf = (year << 13) | (ordinal << 4) | flags."""
    d = datetime.date(year, month, day)
    ordinal = (d - datetime.date(year, 1, 1)).days + 1
    is_leap = (year % 4 == 0 and (year % 100 != 0 or year % 400 == 0))
    flags = 1 if is_leap else 0
    return ((year << 13) | (ordinal << 4) | flags) & 0xFFFFFFFF


def decode_ymdf(ymdf: int) -> tuple[int, int, int]:
    if ymdf & 0x80000000:
        ymdf -= 0x100000000
    year = ymdf >> 13
    ordinal = (ymdf >> 4) & 0x1FF
    d = datetime.date(year, 1, 1) + datetime.timedelta(days=ordinal - 1)
    return d.year, d.month, d.day


def pack_ndt(ts: dict) -> bytes:
    ymdf = encode_ymdf(ts["year"], ts["month"], ts["day"])
    secs = ts["hour"] * 3600 + ts["min"] * 60 + ts["sec"]
    nanos = ts["nanos"]
    return struct.pack("<III", ymdf, secs, nanos)


def unpack_ndt(raw: bytes) -> dict:
    ymdf, secs, nanos = struct.unpack("<III", raw)
    year, month, day = decode_ymdf(ymdf)
    hour = secs // 3600
    rem = secs % 3600
    minute = rem // 60
    sec = rem % 60
    return {"year": year, "month": month, "day": day, "hour": hour, "min": minute, "sec": sec, "nanos": nanos}


def format_ndt(ts: dict) -> str:
    base = "%04d-%02d-%02dT%02d:%02d:%02d" % (
        ts["year"], ts["month"], ts["day"], ts["hour"], ts["min"], ts["sec"],
    )
    nanos = ts["nanos"]
    if nanos == 0:
        return base
    if nanos % 1_000_000 == 0:
        return "%s.%03d" % (base, nanos // 1_000_000)
    if nanos % 1_000 == 0:
        return "%s.%06d" % (base, nanos // 1_000)
    return "%s.%09d" % (base, nanos)


def ts_dict(year: int, month: int, day: int, hour: int, minute: int, sec: int, nanos: int = 0) -> dict:
    return {"year": year, "month": month, "day": day, "hour": hour, "min": minute, "sec": sec, "nanos": nanos}


class TrioMemory(x.Memory):
    """Memory supporting R_X86_64_RELATIVE slot reads, synthetic GLOB_DAT stubs,
    BSS globals (0x64ffe50 EXTRA_FLUSH), and surgical .rodata/.data patches."""

    def __init__(self, image: x.Image, rel_map: dict[int, int], patches: dict[int, int] | None = None,
                 extra_flush_global: int = 0) -> None:
        super().__init__(image)
        self.rel_map = rel_map
        self.patches = patches or {}
        self.extra_flush_global = extra_flush_global & 0xFF
        self.glob_map = dict(GLOB_STUB_ADDRS)

    def bytes_at(self, addr: int, count: int) -> bytes:
        # BSS global 0x64ffe50 (EXTRA_FLUSH) is outside file-backed sections.
        if addr == 0x64FFE50 and count == 1:
            return bytes([self.extra_flush_global])
        data = super().bytes_at(addr, count)
        # Apply R_X86_64_RELATIVE and GLOB_DAT stub overlays for any overlapping 8-byte slot.
        start_q = addr & ~7
        end_q = (addr + count - 1) & ~7
        has_rel = any((q in self.rel_map or q in self.glob_map) for q in range(start_q, end_q + 1, 8))
        has_patch = bool(self.patches) and any(addr <= p < addr + count for p in self.patches)
        if not has_rel and not has_patch:
            return data
        buf = bytearray(data)
        if has_rel:
            for q in range(start_q, end_q + 1, 8):
                val = self.glob_map.get(q)
                if val is None:
                    val = self.rel_map.get(q)
                if val is not None:
                    packed = struct.pack("<Q", val)
                    for i in range(8):
                        a = q + i
                        if addr <= a < addr + count:
                            buf[a - addr] = packed[i]
        if has_patch:
            for p, b in self.patches.items():
                if addr <= p < addr + count:
                    buf[p - addr] = b
        return bytes(buf)


class HeapTracker:
    """Bump allocator with exact live-allocation size & zero-leak tracking."""

    def __init__(self, mem: x.Memory, fill_byte: int = 0xA5) -> None:
        self.mem = mem
        self.fill_byte = fill_byte & 0xFF
        self.cursor = x.HEAP_BASE + 0x100
        self.live: dict[int, int] = {}
        self.static_cursor = x.HEAP_BASE + 0x200000

    def alloc_static(self, size: int, align: int = 16) -> int:
        if size == 0:
            return 1
        self.static_cursor = (self.static_cursor + align - 1) & ~(align - 1)
        va = self.static_cursor
        self.static_cursor += size
        require(self.static_cursor <= x.HEAP_BASE + x.HEAP_SIZE, "static heap exhausted")
        self.mem.put_bytes(va, bytes([self.fill_byte]) * size)
        return va

    def alloc(self, size: int, align: int = 16) -> int:
        require(size > 0, "zero-size malloc")
        self.cursor = (self.cursor + align - 1) & ~(align - 1)
        va = self.cursor
        self.cursor += size
        require(self.cursor <= x.HEAP_BASE + 0x200000, "owned heap exhausted")
        self.mem.put_bytes(va, bytes([self.fill_byte]) * size)
        self.live[va] = size
        return va

    def realloc(self, ptr: int, new_size: int, align: int = 16) -> int:
        if ptr == 0:
            return self.alloc(new_size, align)
        require(ptr in self.live, "realloc of unknown pointer %#x" % ptr)
        old_size = self.live.pop(ptr)
        old_data = self.mem.bytes_at(ptr, min(old_size, new_size))
        self.mem.put_bytes(ptr, bytes([0xDD]) * old_size)
        new_ptr = self.alloc(new_size, align)
        self.mem.put_bytes(new_ptr, old_data)
        return new_ptr

    def free(self, ptr: int, size: int, flags: int = 0) -> None:
        require(flags == 0, "sdallocx flags != 0: %#x" % flags)
        require(ptr in self.live, "free of unknown/double-freed ptr %#x (size=%d)" % (ptr, size))
        expected_size = self.live.pop(ptr)
        require(expected_size == size, "free size mismatch at %#x: got %d expected %d" % (ptr, size, expected_size))
        self.mem.put_bytes(ptr, bytes([0xDD]) * size)


def write_static_bytes(mem: x.Memory, heap: HeapTracker, data: bytes) -> tuple[int, int]:
    if not data:
        return (1, 0)
    va = heap.alloc_static(len(data), align=1)
    mem.put_bytes(va, data)
    return (va, len(data))


def write_owned_string(mem: x.Memory, heap: HeapTracker, dst_va: int, text: str, zero_cap: bool = False) -> None:
    raw = text.encode("utf-8")
    if not raw and zero_cap:
        mem.write(dst_va + 0x00, 8, 0)
        mem.write(dst_va + 0x08, 8, 1)
        mem.write(dst_va + 0x10, 8, 0)
        return
    cap = max(len(raw), 1)
    buf = heap.alloc(cap, align=1)
    if raw:
        mem.put_bytes(buf, raw)
    mem.write(dst_va + 0x00, 8, cap)
    mem.write(dst_va + 0x08, 8, buf)
    mem.write(dst_va + 0x10, 8, len(raw))


def write_static_string_struct(mem: x.Memory, heap: HeapTracker, dst_va: int, text: str) -> None:
    """Write Rust String { cap, ptr, len } backed by static heap (for borrowed L1Map input to 0x47744e0)."""
    raw = text.encode("utf-8")
    if not raw:
        mem.write(dst_va + 0x00, 8, 0)
        mem.write(dst_va + 0x08, 8, 1)
        mem.write(dst_va + 0x10, 8, 0)
        return
    buf = heap.alloc_static(len(raw), align=1)
    mem.put_bytes(buf, raw)
    mem.write(dst_va + 0x00, 8, len(raw))
    mem.write(dst_va + 0x08, 8, buf)
    mem.write(dst_va + 0x10, 8, len(raw))


def write_l1map_borrowed(mem: x.Memory, heap: HeapTracker, dst_va: int, case: dict) -> None:
    """Write L1Map<String, WriterDelay> (32 B) into borrowed memory for 0x47744e0."""
    kind = case["map_kind"]
    entries = list(case["entries"])  # list of [key, count, total_bits, max_bits]
    n = len(entries)
    if kind == "small":
        if n == 0:
            mem.write(dst_va + 0x00, 8, 0)
            mem.write(dst_va + 0x08, 8, 8)
            mem.write(dst_va + 0x10, 8, 0)
            mem.write(dst_va + 0x18, 8, 0)
            return
        cap = case.get("small_cap", n)
        head = case.get("small_head", 0)
        require(cap >= n and 0 <= head < cap, "invalid Small deque geometry: cap=%d head=%d n=%d" % (cap, head, n))
        buf = heap.alloc_static(cap * 48, align=8)
        for idx, (k, cnt, tot_b, max_b) in enumerate(entries):
            row_va = buf + ((head + idx) % cap) * 48
            write_static_string_struct(mem, heap, row_va + 0x00, k)
            mem.write(row_va + 0x18, 8, cnt)
            mem.write(row_va + 0x20, 8, tot_b)
            mem.write(row_va + 0x28, 8, max_b)
        mem.write(dst_va + 0x00, 8, cap)
        mem.write(dst_va + 0x08, 8, buf)
        mem.write(dst_va + 0x10, 8, head)
        mem.write(dst_va + 0x18, 8, n)
        return

    require(kind == "large", "unexpected map_kind: %r" % kind)
    if n == 0:
        mem.write(dst_va + 0x00, 8, MAP_BTREE_TAG)
        mem.write(dst_va + 0x08, 8, 0)
        mem.write(dst_va + 0x10, 8, 0)
        mem.write(dst_va + 0x18, 8, 0)
        return

    def make_node(chunk: list, internal: bool) -> int:
        require(1 <= len(chunk) <= 11, "BTree node len out of range: %d" % len(chunk))
        size = INTERNAL_NODE_SIZE if internal else LEAF_NODE_SIZE
        node = heap.alloc_static(size, align=8)
        mem.put_bytes(node, bytes(size))
        mem.write(node + 0x21A, 2, len(chunk))
        for i, (k, cnt, tot_b, max_b) in enumerate(chunk):
            write_static_string_struct(mem, heap, node + 0x008 + 24 * i, k)
            mem.write(node + 0x110 + 24 * i + 0x00, 8, cnt)
            mem.write(node + 0x110 + 24 * i + 0x08, 8, tot_b)
            mem.write(node + 0x110 + 24 * i + 0x10, 8, max_b)
        return node

    def build_tree(items: list) -> tuple[int, int]:
        if len(items) <= 11:
            return make_node(items, False), 0
        children: list[int] = []
        seps: list = []
        pos = 0
        while pos < len(items):
            rem = len(items) - pos
            if rem <= 11:
                children.append(make_node(items[pos:], False))
                break
            children.append(make_node(items[pos : pos + 5], False))
            seps.append(items[pos + 5])
            pos += 6
        height = 1
        while len(seps) > 11:
            next_children: list[int] = []
            next_seps: list = []
            spos = 0
            while spos < len(seps):
                srem = len(seps) - spos
                if srem <= 11:
                    inode = make_node(seps[spos:], True)
                    for e_idx, child in enumerate(children[spos : spos + srem + 1]):
                        mem.write(inode + 0x220 + 8 * e_idx, 8, child)
                        mem.write(child + 0x000, 8, inode)
                        mem.write(child + 0x218, 2, e_idx)
                    next_children.append(inode)
                    break
                inode = make_node(seps[spos : spos + 5], True)
                for e_idx, child in enumerate(children[spos : spos + 6]):
                    mem.write(inode + 0x220 + 8 * e_idx, 8, child)
                    mem.write(child + 0x000, 8, inode)
                    mem.write(child + 0x218, 2, e_idx)
                next_children.append(inode)
                next_seps.append(seps[spos + 5])
                spos += 6
            children = next_children
            seps = next_seps
            height += 1
        root = make_node(seps, True)
        for e_idx, child in enumerate(children):
            mem.write(root + 0x220 + 8 * e_idx, 8, child)
            mem.write(child + 0x000, 8, root)
            mem.write(child + 0x218, 2, e_idx)
        return root, height

    root, height = build_tree(entries)
    mem.write(dst_va + 0x00, 8, MAP_BTREE_TAG)
    mem.write(dst_va + 0x08, 8, root)
    mem.write(dst_va + 0x10, 8, height)
    mem.write(dst_va + 0x18, 8, n)


def install_common_hooks(m: x.Machine, heap: HeapTracker) -> None:
    """Install allocator + libc hooks shared by all 3 targets."""
    def h_malloc(mac: x.Machine) -> None:
        size = mac.regs[x.RDI]
        mac.regs[x.RAX] = heap.alloc(size, align=16)

    def h_mallocx(mac: x.Machine) -> None:
        size = mac.regs[x.RDI]
        mac.regs[x.RAX] = heap.alloc(size, align=16)

    def h_realloc(mac: x.Machine) -> None:
        ptr, new_size = mac.regs[x.RDI], mac.regs[x.RSI]
        mac.regs[x.RAX] = heap.realloc(ptr, new_size, align=16)

    def h_rallocx(mac: x.Machine) -> None:
        ptr, new_size = mac.regs[x.RDI], mac.regs[x.RSI]
        mac.regs[x.RAX] = heap.realloc(ptr, new_size, align=16)

    def h_dealloc(mac: x.Machine) -> None:
        heap.free(mac.regs[x.RDI], mac.regs[x.RSI], mac.regs[x.RDX])
        mac.regs[x.RAX] = 0

    def h_memcpy(mac: x.Machine) -> None:
        dst, src, n = mac.regs[x.RDI], mac.regs[x.RSI], mac.regs[x.RDX]
        if n:
            mac.memory.put_bytes(dst, mac.memory.bytes_at(src, n))
        mac.regs[x.RAX] = dst

    def h_memmove(mac: x.Machine) -> None:
        dst, src, n = mac.regs[x.RDI], mac.regs[x.RSI], mac.regs[x.RDX]
        if n:
            data = mac.memory.bytes_at(src, n)
            mac.memory.put_bytes(dst, data)
        mac.regs[x.RAX] = dst

    def h_bcmp(mac: x.Machine) -> None:
        a, b, n = mac.regs[x.RDI], mac.regs[x.RSI], mac.regs[x.RDX]
        ba = mac.memory.bytes_at(a, n) if n else b""
        bb = mac.memory.bytes_at(b, n) if n else b""
        mac.regs[x.RAX] = 0 if ba == bb else 1

    def h_memcmp(mac: x.Machine) -> None:
        a, b, n = mac.regs[x.RDI], mac.regs[x.RSI], mac.regs[x.RDX]
        ba = mac.memory.bytes_at(a, n) if n else b""
        bb = mac.memory.bytes_at(b, n) if n else b""
        if ba == bb:
            mac.regs[x.RAX] = 0
        elif ba < bb:
            mac.regs[x.RAX] = 0xFFFFFFFFFFFFFFFF
        else:
            mac.regs[x.RAX] = 1

    def h_f64_format(mac: x.Machine) -> None:
        buf_ptr = mac.regs[x.RDI]
        bits = mac.xmm[0] & 0xFFFFFFFFFFFFFFFF
        text = format_serde_json_f64(bits).encode("ascii")
        mac.memory.put_bytes(buf_ptr, text)
        mac.regs[x.RAX] = buf_ptr + len(text)

    def h_panic(label: str):
        def _hook(mac: x.Machine) -> None:
            raise x.Panicked(label)
        return _hook

    m.real = frozenset(TARGET_FDES) | frozenset(HELPER_FDES) | {0x476E130}

    m.slots[0x6355830] = h_malloc
    m.slots[0x63577F0] = h_mallocx
    m.slots[0x635A7A0] = h_realloc
    m.slots[0x635A790] = h_rallocx
    m.slots[0x635DE30] = h_dealloc
    m.slots[STUB_MEMCPY] = h_memcpy
    m.slots[STUB_MEMMOVE] = h_memmove
    m.slots[STUB_BCMP] = h_bcmp
    m.slots[STUB_MEMCMP] = h_memcmp
    m.slots[FN_F64_FORMAT] = h_f64_format
    m.slots[0x141E264] = h_panic("handle_alloc_error")
    m.slots[0x141E251] = h_panic("capacity_overflow")
    m.slots[0x1680CAB] = h_panic("panic_in_cleanup")
    m.slots[0x1680C10] = h_panic("unreachable_830")
    m.slots[0x1681E40] = h_panic("slice_index_err")
    m.slots[0x1681DA0] = h_panic("slice_index_err_520")
    m.slots[0x1680E60] = h_panic("unreachable_730")
    m.slots[0x1680BD0] = h_panic("unwrap_failed")


def make_timestamp_fmt_hooks(m: x.Machine, heap: HeapTracker, inject_ts_err: dict | None = None,
                             err_drop_log: list[int] | None = None) -> None:
    """Hook core::fmt::write (0x64df6f0) and serde_json::Error::io (0x64e13c8) called inside native 0x4779470."""
    def h_fmt_write(mac: x.Machine) -> None:
        # rdi = &mut IoWriteAdapter { &mut Vec<u8> at +0, &mut Formatter at +8, error: Option<io::Error> at +0x10 }
        # rcx = &args ([&ref_to_ref_to_ndt, fn_ptr])
        adapter_ptr = mac.regs[x.RDI]
        args_ptr = mac.regs[x.RCX]
        if inject_ts_err is not None and inject_ts_err["where"] == "timestamp":
            # Signal io::Error stored at [adapter_ptr + 0x10], return al=1 so 0x4779470 calls 0x64e13c8.
            mac.memory.write(adapter_ptr + 0x10, 8, IO_ERR_SENTINEL)
            mac.regs[x.RAX] = 1
            return
        # Follow triple indirection created by 0x477947c..0x47794cf: args[0] -> &(&(&NaiveDateTime)).
        p1 = mac.memory.read(args_ptr, 8)
        p2 = mac.memory.read(p1, 8)
        p3 = mac.memory.read(p2, 8)
        ndt_ptr = mac.memory.read(p3, 8)
        ts = unpack_ndt(mac.memory.bytes_at(ndt_ptr, 12))
        rendered = format_ndt(ts).encode("ascii")
        vec_ref_ptr = mac.memory.read(adapter_ptr, 8)
        vec_ptr = mac.memory.read(vec_ref_ptr, 8)
        cap = mac.memory.read(vec_ptr + 0x00, 8)
        buf = mac.memory.read(vec_ptr + 0x08, 8)
        length = mac.memory.read(vec_ptr + 0x10, 8)
        if length + len(rendered) > cap:
            new_cap = max(cap * 2, length + len(rendered))
            buf = heap.realloc(buf, new_cap, align=16)
            mac.memory.write(vec_ptr + 0x00, 8, new_cap)
            mac.memory.write(vec_ptr + 0x08, 8, buf)
        mac.memory.put_bytes(buf + length, rendered)
        mac.memory.write(vec_ptr + 0x10, 8, length + len(rendered))
        mac.regs[x.RAX] = 0

    def h_json_err_io(mac: x.Machine) -> None:
        # Allocate a real 0x28-byte serde_json::Error box with tag chosen by inject_ts_err!
        spec = inject_ts_err or {"err_tag": 1, "zero_cap": False}
        err_box = make_json_error_box(mac.memory, heap, spec["err_tag"], spec.get("zero_cap", False))
        if err_drop_log is not None:
            err_drop_log.append(spec["err_tag"])
        mac.regs[x.RAX] = err_box

    m.slots[0x1680500] = h_fmt_write
    m.slots[FN_JSON_ERR_IO] = h_json_err_io


def make_json_error_box(mem: x.Memory, heap: HeapTracker, tag: int, zero_cap: bool = False) -> int:
    """Build a 0x28-byte boxed serde_json::Error matching 0x4774658..0x4774690."""
    box = heap.alloc(0x28, align=8)
    mem.put_bytes(box, bytes(0x28))
    mem.write(box + 0x00, 8, tag)
    if tag == 0:
        # Heap-allocated Box<str> / String message at +0x08 (ptr), +0x10 (cap/len).
        if zero_cap:
            mem.write(box + 0x08, 8, 1)
            mem.write(box + 0x10, 8, 0)
        else:
            msg = b"synthetic json message"
            buf = heap.alloc(len(msg), align=1)
            mem.put_bytes(buf, msg)
            mem.write(box + 0x08, 8, buf)
            mem.write(box + 0x10, 8, len(msg))
    elif tag == 1:
        # io::Error at +0x08: low 2 bits == 0 => raw OS error (no heap drop needed inside native 0x4775060).
        mem.write(box + 0x08, 8, 0x10)
    else:
        # Static / unit error variant (tag >= 2): no inner allocation.
        mem.write(box + 0x08, 8, 0)
    return box


def emulate_drain(image: x.Image, case: dict, patches: dict[int, int] | None = None,
                  out_fill: int = 0xA5) -> tuple[dict, set[int], int]:
    """Emulate Target 1: 0x47718a0 (rwlock_drain), calling 0x476be20 + 0x47744e0 + 0x4766510 natively."""
    rel = image.relative()
    m = x.Machine(image, patches=patches)
    m.memory = TrioMemory(image, rel, patches=patches, extra_flush_global=case["extra_flush_global"])
    m.memory.reset()
    heap = HeapTracker(m.memory, fill_byte=out_fill)
    install_common_hooks(m, heap)

    # State struct at state_va (0x100 B):
    #   +0x00..+0x48: directory + registration (opaque to 0x47718a0)
    #   +0x48..+0x98: stream: Option<RecordWriter> (80 B; None sentinel = 1<<63 at +0x48)
    #   +0x98..+0x9c: date: NaiveDate (4 B)
    #   +0x9c..+0xa8: last_time: NaiveDateTime (12 B)
    #   +0xa8..+0xaa: hour: Option<u8> (discr +0xa8, val +0xa9)
    #   +0xaa:        extra_flush: u8
    #   +0xb0..+0xd0: by_reader: hashbrown RawTable (ctrl, bucket_mask, growth_left, items)
    #   +0xd0..+0xe8: cadence: Cadence
    state_va = heap.alloc_static(0x100, align=16)
    m.memory.put_bytes(state_va, bytes([out_fill]) * 0x100)

    if case["stream_present"]:
        m.memory.put_bytes(state_va + 0x48, bytes(0x50))
        m.memory.write(state_va + 0x48, 8, 1)  # stream_id = 1 (Some)
    else:
        m.memory.put_bytes(state_va + 0x48, bytes(0x50))
        m.memory.write(state_va + 0x48, 8, RW_NONE_NICHE)

    init_d = case["initial_date"]
    m.memory.write(state_va + 0x98, 4, encode_ymdf(init_d["year"], init_d["month"], init_d["day"]))
    m.memory.put_bytes(state_va + 0x9C, pack_ndt(case["initial_last_time"]))
    if case["initial_hour"] is None:
        m.memory.write(state_va + 0xA8, 1, 0)
        m.memory.write(state_va + 0xA9, 1, 0)
    else:
        m.memory.write(state_va + 0xA8, 1, 1)
        m.memory.write(state_va + 0xA9, 1, case["initial_hour"])
    m.memory.write(state_va + 0xAA, 1, case["extra_flush_local"] & 0xFF)

    # Populate hashbrown::HashMap<ReadSite, WriterDelay> at state_va + 0xb0.
    entries = case["entries"]
    n_items = len(entries)
    if n_items == 0:
        m.memory.write(state_va + 0xB0, 8, VA_EMPTY_CTRL)
        m.memory.write(state_va + 0xB8, 8, 0)
        m.memory.write(state_va + 0xC0, 8, 0)
        m.memory.write(state_va + 0xC8, 8, 0)
        initial_table_alloc = None
    else:
        buckets = 4
        while buckets < n_items * 2:
            buckets *= 2
        mask = buckets - 1
        alloc_size = 49 * mask + 0x41  # 48*buckets + buckets + 16
        alloc_ptr = heap.alloc(alloc_size, align=16)
        initial_table_alloc = (alloc_ptr, alloc_size)
        ctrl = alloc_ptr + 48 * buckets
        m.memory.put_bytes(ctrl, b"\xff" * (buckets + 16))
        for idx, ent in enumerate(entries):
            m.memory.write(ctrl + idx, 1, idx & 0x7F)  # FULL h2 byte (< 0x80)
            slot_va = ctrl - (idx + 1) * 48
            if ent["site_kind"] == "named":
                ptr, length = write_static_bytes(m.memory, heap, ent["name"].encode("utf-8"))
                m.memory.write(slot_va + 0x00, 8, 0)  # Named niche
                m.memory.write(slot_va + 0x08, 8, ptr)
                m.memory.write(slot_va + 0x10, 8, length)
            else:
                ptr, length = write_static_bytes(m.memory, heap, ent["name"].encode("utf-8"))
                m.memory.write(slot_va + 0x00, 8, ptr)  # Caller non-null fln ptr
                m.memory.write(slot_va + 0x08, 8, length)
                m.memory.write(slot_va + 0x10, 8, ent["line"] & 0xFFFFFFFF)
            m.memory.write(slot_va + 0x18, 8, ent["count"])
            m.memory.write(slot_va + 0x20, 8, ent["total_bits"])
            m.memory.write(slot_va + 0x28, 8, ent["max_bits"])
        m.memory.write(state_va + 0xB0, 8, ctrl)
        m.memory.write(state_va + 0xB8, 8, mask)
        m.memory.write(state_va + 0xC0, 8, buckets - n_items)
        m.memory.write(state_va + 0xC8, 8, n_items)

    events: list[str] = []
    clock_calls = 0
    cadence_ticked = False
    rotated = False
    emitted_line: str | None = None
    next_stream_id = 2

    def h_utc_now(mac: x.Machine) -> None:
        nonlocal clock_calls
        clock_calls += 1
        out = mac.regs[x.RDI]
        ts = case["t1"] if clock_calls == 1 else case["t2"]
        mac.memory.put_bytes(out, pack_ndt(ts))
        events.append("clock%d" % clock_calls)

    def h_cadence_tick(mac: x.Machine) -> None:
        nonlocal cadence_ticked
        require(mac.regs[x.RDI] == state_va + 0xD0, "Cadence::tick wrong self ptr")
        cadence_ticked = True
        events.append("cadence_tick")
        mac.regs[x.RAX] = 1 if case["cadence_due"] else 0

    def h_codeloc_fmt(mac: x.Machine) -> None:
        # rdi = out_str_ptr, rsi = &CodeLocation { fln_ptr, fln_len, line_u32 }
        out_ptr = mac.regs[x.RDI]
        loc_ptr = mac.regs[x.RSI]
        fln_ptr = mac.memory.read(loc_ptr + 0x00, 8)
        fln_len = mac.memory.read(loc_ptr + 0x08, 8)
        line_no = mac.memory.read(loc_ptr + 0x10, 4)
        fln = mac.memory.bytes_at(fln_ptr, fln_len).decode("utf-8") if fln_len else ""
        rendered = ("%s:%d" % (fln, line_no)).replace("/", ":")
        write_owned_string(mac.memory, heap, out_ptr, rendered, zero_cap=False)

    def h_select_bucket(mac: x.Machine) -> None:
        # rdi = out Option<(NaiveDate, Option<u8>, String)>, rsi = &DailyLiner, rdx = &NaiveDateTime
        out = mac.regs[x.RDI]
        require(mac.regs[x.RSI] == state_va, "select_bucket wrong liner ptr")
        events.append("select_bucket")
        rot = case["rotation"]
        if rot is None:
            mac.memory.put_bytes(out, bytes(0x20))
            mac.memory.write(out + 0x08, 8, RW_NONE_NICHE)  # None niche at +0x08 (String.cap)
            return
        mac.memory.write(out + 0x00, 4, encode_ymdf(rot["year"], rot["month"], rot["day"]))
        if rot["hour"] is None:
            mac.memory.write(out + 0x04, 1, 0)
            mac.memory.write(out + 0x05, 1, 0)
        else:
            mac.memory.write(out + 0x04, 1, 1)
            mac.memory.write(out + 0x05, 1, rot["hour"])
        write_owned_string(mac.memory, heap, out + 0x08, rot["path"], zero_cap=rot.get("zero_cap", False))

    def h_rw_open(mac: x.Machine) -> None:
        nonlocal rotated, next_stream_id
        out_rw = mac.regs[x.RDI]
        path_str_ptr = mac.regs[x.RSI]
        cap = mac.memory.read(path_str_ptr + 0x00, 8)
        buf = mac.memory.read(path_str_ptr + 0x08, 8)
        length = mac.memory.read(path_str_ptr + 0x10, 8)
        path_txt = mac.memory.bytes_at(buf, length).decode("utf-8") if length else ""
        if cap != 0:
            heap.free(buf, cap, 0)
        mac.memory.put_bytes(out_rw, bytes(0x50))
        mac.memory.write(out_rw, 8, next_stream_id)
        events.append("open:%s:%d" % (path_txt, next_stream_id))
        next_stream_id += 1
        rotated = True

    def h_rw_drop(mac: x.Machine) -> None:
        rw_ptr = mac.regs[x.RDI]
        sid = mac.memory.read(rw_ptr, 8)
        events.append("drop_rw:%d" % sid)

    def h_rw_write_record(mac: x.Machine) -> None:
        nonlocal emitted_line
        rw_ptr = mac.regs[x.RDI]
        sid = mac.memory.read(rw_ptr, 8)
        b_ptr = mac.regs[x.RDX]
        b_len = mac.regs[x.RCX]
        emitted_line = mac.memory.bytes_at(b_ptr, b_len).decode("utf-8")
        events.append("write_record:%d" % sid)

    def h_rw_ensure_writer(mac: x.Machine) -> None:
        rw_ptr = mac.regs[x.RDI]
        sid = mac.memory.read(rw_ptr, 8)
        events.append("ensure_writer:%d" % sid)
        mac.regs[x.RAX] = BUF_WRITER_SENTINEL

    def h_bufwriter_flush(mac: x.Machine) -> None:
        require(mac.regs[x.RDI] == BUF_WRITER_SENTINEL, "flush wrong BufWriter ptr")
        if case["flush_err"]:
            events.append("flush_err")
            mac.regs[x.RAX] = IO_ERR_SENTINEL
        else:
            events.append("flush_ok")
            mac.regs[x.RAX] = 0

    def h_io_err_drop(mac: x.Machine) -> None:
        slot = mac.regs[x.RDI]
        val = mac.memory.read(slot, 8)
        require(val == IO_ERR_SENTINEL, "io_err_drop wrong error ptr: %#x" % val)
        events.append("drop_io_err")

    make_timestamp_fmt_hooks(m, heap)
    m.slots[FN_UTC_NOW] = h_utc_now
    m.slots[FN_CADENCE_TICK] = h_cadence_tick
    m.slots[FN_CODELOC_FMT] = h_codeloc_fmt
    m.slots[FN_SELECT_BUCKET] = h_select_bucket
    m.slots[FN_RW_OPEN] = h_rw_open
    m.calls[FN_RW_DROP] = h_rw_drop
    m.calls[FN_RW_WRITE_RECORD] = h_rw_write_record
    m.calls[FN_RW_ENSURE_WRITER] = h_rw_ensure_writer
    m.calls[FN_BUFWRITER_FLUSH] = h_bufwriter_flush
    m.calls[FN_IO_ERR_DROP] = h_io_err_drop

    # Allow enough steps for 65-entry BTreeMap drain + sort + JSON serialize + drop.
    m.step_limit = 600000
    m.run(FN_DRAIN, {x.RDI: state_va})

    remaining_items = m.memory.read(state_va + 0xC8, 8)
    drained = remaining_items == 0 and n_items > 0
    # If the HashMap was NOT drained, its backing table allocation legitimately stays live in state_va+0xb0.
    if not drained and initial_table_alloc is not None:
        heap.free(initial_table_alloc[0], initial_table_alloc[1], 0)

    fy, fm, fd = decode_ymdf(m.memory.read(state_va + 0x98, 4))
    h_discr = m.memory.read(state_va + 0xA8, 1)
    h_val = m.memory.read(state_va + 0xA9, 1)
    final_hour = h_val if h_discr == 1 else None
    final_last_time = unpack_ndt(m.memory.bytes_at(state_va + 0x9C, 12))

    result = {
        "clock_calls": clock_calls,
        "cadence_ticked": cadence_ticked,
        "drained": drained,
        "remaining_items": remaining_items,
        "rotated": rotated,
        "events": events,
        "emitted_line": emitted_line,
        "final_date": {"year": fy, "month": fm, "day": fd},
        "final_hour": final_hour,
        "final_last_time": final_last_time,
        "leaked_allocs": len(heap.live),
    }
    return result, m.seen, m.steps


def emulate_frame(image: x.Image, case: dict, patches: dict[int, int] | None = None,
                  out_fill: int = 0xA5) -> tuple[dict, set[int], int]:
    """Emulate Target 2: 0x47744e0 (delay_report_frame) standalone."""
    rel = image.relative()
    m = x.Machine(image, patches=patches)
    m.memory = TrioMemory(image, rel, patches=patches)
    m.memory.reset()
    heap = HeapTracker(m.memory, fill_byte=out_fill)
    install_common_hooks(m, heap)

    rw_va = heap.alloc_static(0x50, align=16)
    m.memory.put_bytes(rw_va, bytes([out_fill]) * 0x50)
    m.memory.write(rw_va, 8, 1)

    ts_arg_va = heap.alloc_static(0x10, align=8)
    m.memory.put_bytes(ts_arg_va, bytes([out_fill]) * 0x10)
    m.memory.put_bytes(ts_arg_va, pack_ndt(case["now"]))

    # Event tuple at rdx (0x30 B): +0x00 NaiveDateTime (12 B), +0x10 L1Map<String, WriterDelay> (32 B).
    event_va = heap.alloc_static(0x30, align=16)
    m.memory.put_bytes(event_va, bytes([out_fill]) * 0x30)
    m.memory.put_bytes(event_va + 0x00, pack_ndt(case["now"]))
    write_l1map_borrowed(m.memory, heap, event_va + 0x10, case)

    emitted_line: str | None = None
    emitted_ts: str | None = None
    err_drop_log: list[int] = []
    inject = case.get("inject_err")

    def h_rw_write_record(mac: x.Machine) -> None:
        nonlocal emitted_line, emitted_ts
        require(mac.regs[x.RDI] == rw_va, "write_record wrong rw ptr")
        emitted_ts = format_ndt(unpack_ndt(mac.memory.bytes_at(mac.regs[x.RSI], 12)))
        emitted_line = mac.memory.bytes_at(mac.regs[x.RDX], mac.regs[x.RCX]).decode("utf-8")

    make_timestamp_fmt_hooks(m, heap, inject_ts_err=inject, err_drop_log=err_drop_log)
    m.calls[FN_RW_WRITE_RECORD] = h_rw_write_record

    if inject is not None and inject["where"] == "map":
        def h_map_ser_err(mac: x.Machine) -> None:
            box = make_json_error_box(mac.memory, heap, inject["err_tag"], inject.get("zero_cap", False))
            err_drop_log.append(inject["err_tag"])
            mac.regs[x.RAX] = box
        m.real = m.real - {FN_DELAY_MAP_SER}
        m.calls[FN_DELAY_MAP_SER] = h_map_ser_err

    m.step_limit = 600000
    m.run(FN_FRAME, {x.RDI: rw_va, x.RSI: ts_arg_va, x.RDX: event_va})

    result = {
        "emitted_line": emitted_line,
        "emitted_ts": emitted_ts,
        "json_err_dropped_tag": err_drop_log[0] if err_drop_log else None,
        "leaked_allocs": len(heap.live),
    }
    return result, m.seen, m.steps


def emulate_savep(image: x.Image, case: dict, patches: dict[int, int] | None = None,
                  out_fill: int = 0xA5) -> tuple[dict, set[int], int]:
    """Emulate Target 3: 0x4773b90 (alert_savep) with native Path, MessagePack, Pretty JSON, and error wrappers."""
    rel = image.relative()
    m = x.Machine(image, patches=patches)
    m.memory = TrioMemory(image, rel, patches=patches)
    m.memory.reset()
    heap = HeapTracker(m.memory, fill_byte=out_fill)
    install_common_hooks(m, heap)

    cfg_va = heap.alloc_static(16, align=8)
    m.memory.put_bytes(cfg_va, bytes([out_fill]) * 16)
    m.memory.write(cfg_va, 8, case["threshold"])

    path_bytes = case["path"].encode("utf-8")
    path_va, path_len = write_static_bytes(m.memory, heap, path_bytes)

    ensure_dirs_called = False
    stage_called = False
    caller_loc_forwarded = False
    payload_hex: str | None = None
    anyhow_msgs: dict[int, str] = {}
    anyhow_seq = 1

    def h_eq_ignore_ascii_case(mac: x.Machine) -> None:
        p1, n1, p2, n2 = mac.regs[x.RDI], mac.regs[x.RSI], mac.regs[x.RDX], mac.regs[x.RCX]
        b1 = mac.memory.bytes_at(p1, n1) if n1 else b""
        b2 = mac.memory.bytes_at(p2, n2) if n2 else b""
        mac.regs[x.RAX] = 1 if b1.lower() == b2.lower() else 0

    def h_ensure_dirs(mac: x.Machine) -> None:
        nonlocal ensure_dirs_called
        got_path = mac.memory.bytes_at(mac.regs[x.RDI], mac.regs[x.RSI]) if mac.regs[x.RSI] else b""
        require(got_path == path_bytes, "ensure_dirs path mismatch: %r vs %r" % (got_path, path_bytes))
        ensure_dirs_called = True
        mac.regs[x.RAX] = ENSURE_ERR_SENTINEL if case["ensure_dirs_err"] else 0

    def h_write_bytes(mac: x.Machine) -> None:
        nonlocal stage_called, caller_loc_forwarded, payload_hex
        b_ptr, b_len = mac.regs[x.RDI], mac.regs[x.RSI]
        p_ptr, p_len = mac.regs[x.RDX], mac.regs[x.RCX]
        loc_ptr = mac.regs[x.R8]
        got_path = mac.memory.bytes_at(p_ptr, p_len) if p_len else b""
        require(got_path == path_bytes, "write_bytes path mismatch: %r vs %r" % (got_path, path_bytes))
        payload_hex = (mac.memory.bytes_at(b_ptr, b_len) if b_len else b"").hex()
        stage_called = True
        caller_loc_forwarded = (loc_ptr == CALLER_LOC_SENTINEL)
        mac.regs[x.RAX] = STAGE_ERR_SENTINEL if case["stage_err"] else 0

    def h_anyhow_fmt_err(mac: x.Machine) -> None:
        nonlocal anyhow_seq
        # Called by native 0x4773ef0 / 0x4773fc0 with rdi = template (0x44e417), rsi = &args[2].
        tmpl_va = mac.regs[x.RDI]
        args_va = mac.regs[x.RSI]
        tmpl = mac.memory.bytes_at(tmpl_va, len(PINNED_RODATA_BYTES[VA_TMPL_SAVEP_ERR]))
        require(tmpl == PINNED_RODATA_BYTES[VA_TMPL_SAVEP_ERR], "unexpected savep error template: %r" % (tmpl,))
        arg0_ptr = mac.memory.read(args_va + 0x00, 8)
        arg0_fn = mac.memory.read(args_va + 0x08, 8)
        require(arg0_fn == FN_STR_REF_FMT, "expected str_ref_fmt callback, got %#x" % arg0_fn)
        s_ptr = mac.memory.read(arg0_ptr + 0x00, 8)
        s_len = mac.memory.read(arg0_ptr + 0x08, 8)
        s_txt = mac.memory.bytes_at(s_ptr, s_len).decode("utf-8") if s_len else ""
        arg1_fn = mac.memory.read(args_va + 0x18, 8)
        if arg1_fn == RELATIVE_SLOTS[SLOT_JSON_ERR_FMT]:
            err_detail = "synthetic json codec error"
        elif arg1_fn == RELATIVE_SLOTS[SLOT_RMP_ERR_FMT]:
            err_detail = "synthetic rmp codec error"
        else:
            raise x.Halt("unexpected savep error Display callback: %#x" % arg1_fn)
        err_id = ANYHOW_ERR_BASE + anyhow_seq
        anyhow_seq += 1
        anyhow_msgs[err_id] = "savep %s: %s" % (s_txt, err_detail)
        mac.regs[x.RAX] = err_id

    m.calls[FN_EQ_IGNORE_ASCII_CASE] = h_eq_ignore_ascii_case
    m.slots[FN_ENSURE_DIRS] = h_ensure_dirs
    m.slots[FN_WRITE_BYTES_TO_FILE] = h_write_bytes
    m.calls[FN_ANYHOW_FMT_ERR] = h_anyhow_fmt_err

    inject_ser = case.get("inject_ser_err")
    if inject_ser == "json":
        def h_json_ser_err(mac: x.Machine) -> None:
            mac.regs[x.RAX] = make_json_error_box(mac.memory, heap, tag=0, zero_cap=False)
        m.real = m.real - {FN_ALERT_JSON_SER}
        m.calls[FN_ALERT_JSON_SER] = h_json_ser_err
    elif inject_ser == "rmp_map_len":
        def h_rmp_map_err(mac: x.Machine) -> None:
            out = mac.regs[x.RDI]
            # rmp ValueWriteError::InvalidMarkerWrite(io::Error) -> tag 0, io::Error at +8 (raw OS error 0x10).
            mac.memory.write(out + 0x00, 8, 0)
            mac.memory.write(out + 0x08, 8, 0x10)
            mac.regs[x.RAX] = out
        m.real = m.real - {FN_RMP_WRITE_MAP_LEN}
        m.calls[FN_RMP_WRITE_MAP_LEN] = h_rmp_map_err
    elif inject_ser == "rmp_str":
        def h_rmp_str_err(mac: x.Machine) -> None:
            # Returns (tag=0, io_err=0x10) in (rax, rdx) matching 0x4773d0d..0x4773e45!
            mac.regs[x.RAX] = 0
            mac.regs[x.RDX] = 0x10
            mac.keep_rdx = True
        m.real = m.real - {FN_RMP_WRITE_STR}
        m.calls[FN_RMP_WRITE_STR] = h_rmp_str_err
    elif inject_ser == "rmp_uint":
        def h_rmp_uint_err(mac: x.Machine) -> None:
            out = mac.regs[x.RDI]
            mac.memory.write(out + 0x00, 8, 0)
            mac.memory.write(out + 0x08, 8, 0x10)
            mac.regs[x.RAX] = out
        m.real = m.real - {FN_RMP_WRITE_UINT}
        m.calls[FN_RMP_WRITE_UINT] = h_rmp_uint_err

    m.run(FN_SAVEP, {x.RDI: cfg_va, x.RSI: path_va, x.RDX: path_len, x.RCX: CALLER_LOC_SENTINEL})
    ret = m.regs[x.RAX]

    if case["path"] == "/dev/null":
        codec = "null_skip"
    elif payload_hex is not None and payload_hex.startswith("81"):
        codec = "rmp"
    elif inject_ser in ("rmp_map_len", "rmp_str", "rmp_uint"):
        codec = "rmp"
    elif inject_ser == "json":
        codec = "json"
    elif payload_hex is not None:
        codec = "json"
    else:
        # ensure_dirs failed before stage; determine codec from path extension.
        codec = "rmp" if is_rmp_path(case["path"]) else "json"

    if ret == 0:
        err_msg = None
    elif ret == ENSURE_ERR_SENTINEL:
        err_msg = "ensure_dirs_err"
    elif ret == STAGE_ERR_SENTINEL:
        err_msg = "stage_err"
    elif ret in anyhow_msgs:
        err_msg = anyhow_msgs[ret]
    else:
        err_msg = "unknown_err_%#x" % ret

    result = {
        "ok": ret == 0,
        "codec": codec,
        "payload_hex": payload_hex,
        "ensure_dirs_called": ensure_dirs_called,
        "stage_called": stage_called,
        "caller_loc_forwarded": caller_loc_forwarded,
        "err_message": err_msg,
        "leaked_allocs": len(heap.live),
    }
    return result, m.seen, m.steps


def is_rmp_path(path: str) -> bool:
    """Exact Rust std::path::Path::new(path).extension().is_some_and(|e| e.eq_ignore_ascii_case("rmp"))."""
    # Strip trailing slashes (except root), take final component.
    p = path.rstrip("/")
    if not p:
        return False
    comp = p.rsplit("/", 1)[-1]
    if comp in (".", ".."):
        return False
    dot = comp.rfind(".")
    if dot <= 0:
        return False
    return comp[dot + 1 :].lower() == "rmp"


def json_escape_str(s: str) -> str:
    return json.dumps(s, ensure_ascii=False, sort_keys=True)


def format_delay_json_line(ts: dict, sorted_rows: list[tuple[str, int, int, int]]) -> str:
    """Reference model for #115 0x47744e0 -> 0x4776230 -> 0x4771750 (JSON tuple-array format)."""
    parts = []
    for k, cnt, tot_b, max_b in sorted_rows:
        def fmt_f(bits: int) -> str:
            val = bits_to_f64(bits)
            return "null" if not math.isfinite(val) else format_serde_json_f64(bits)
        parts.append('[%s,{"n":%d,"total":%s,"max":%s}]' % (json_escape_str(k), cnt, fmt_f(tot_b), fmt_f(max_b)))
    return '["%s",[%s]]\n' % (format_ndt(ts), ",".join(parts))


def encode_rmp_alert(threshold: int) -> bytes:
    """Reference model for #115 0x4773b90 MessagePack named struct encoding."""
    out = bytearray([0x81, 0xA0 | 27])
    out.extend(b"bucket_limit_mult_threshold")
    if threshold <= 0x7F:
        out.append(threshold)
    elif threshold <= 0xFF:
        out.extend(struct.pack(">BB", 0xCC, threshold))
    elif threshold <= 0xFFFF:
        out.extend(struct.pack(">BH", 0xCD, threshold))
    elif threshold <= 0xFFFFFFFF:
        out.extend(struct.pack(">BI", 0xCE, threshold))
    else:
        out.extend(struct.pack(">BQ", 0xCF, threshold))
    return bytes(out)


def model_case(case: dict) -> dict:
    tgt = case["target"]
    if tgt == "rwlock_drain":
        events = ["clock1", "cadence_tick"]
        n = len(case["entries"])
        if not (case["cadence_due"] and n > 0):
            return {
                "clock_calls": 1,
                "cadence_ticked": True,
                "drained": False,
                "remaining_items": n,
                "rotated": False,
                "events": events,
                "emitted_line": None,
                "final_date": case["initial_date"],
                "final_hour": case["initial_hour"],
                "final_last_time": case["initial_last_time"],
                "leaked_allocs": 0,
            }
        # Drain & build sorted/collapsed delay table (last drained wins on key collision).
        rows = []
        for ent in case["entries"]:
            if ent["site_kind"] == "caller":
                key = ("%s:%d" % (ent["name"], ent["line"])).replace("/", ":")
            else:
                key = ent["name"]
            rows.append((key, ent["count"], ent["total_bits"], ent["max_bits"]))
        rows.sort(key=lambda r: r[0].encode("utf-8"))
        collapsed = []
        for row in rows:
            if collapsed and collapsed[-1][0] == row[0]:
                collapsed[-1] = row
            else:
                collapsed.append(row)
        events.append("clock2")
        events.append("select_bucket")
        if not case["stream_present"]:
            return {
                "clock_calls": 2,
                "cadence_ticked": True,
                "drained": True,
                "remaining_items": 0,
                "rotated": False,
                "events": events,
                "emitted_line": None,
                "final_date": case["initial_date"],
                "final_hour": case["initial_hour"],
                "final_last_time": case["initial_last_time"],
                "leaked_allocs": 0,
            }
        sid = 1
        rot = case["rotation"]
        final_date = case["initial_date"]
        final_hour = case["initial_hour"]
        if rot is not None:
            events.append("open:%s:2" % rot["path"])
            events.append("drop_rw:1")
            sid = 2
            final_date = {"year": rot["year"], "month": rot["month"], "day": rot["day"]}
            final_hour = rot["hour"]
        line = format_delay_json_line(case["t2"], collapsed)
        events.append("write_record:%d" % sid)
        if (case["extra_flush_local"] & 0xFF) != 0 and (case["extra_flush_global"] & 0xFF) != 0:
            events.append("ensure_writer:%d" % sid)
            if case["flush_err"]:
                events.append("flush_err")
                events.append("drop_io_err")
            else:
                events.append("flush_ok")
        return {
            "clock_calls": 2,
            "cadence_ticked": True,
            "drained": True,
            "remaining_items": 0,
            "rotated": rot is not None,
            "events": events,
            "emitted_line": line,
            "final_date": final_date,
            "final_hour": final_hour,
            "final_last_time": case["t2"],
            "leaked_allocs": 0,
        }

    if tgt == "delay_report_frame":
        inject = case.get("inject_err")
        if inject is not None:
            return {
                "emitted_line": None,
                "emitted_ts": None,
                "json_err_dropped_tag": inject["err_tag"],
                "leaked_allocs": 0,
            }
        rows = [(e[0], e[1], e[2], e[3]) for e in case["entries"]]
        return {
            "emitted_line": format_delay_json_line(case["now"], rows),
            "emitted_ts": format_ndt(case["now"]),
            "json_err_dropped_tag": None,
            "leaked_allocs": 0,
        }

    require(tgt == "alert_savep", "unknown target %r" % tgt)
    path = case["path"]
    if path == "/dev/null":
        return {
            "ok": True,
            "codec": "null_skip",
            "payload_hex": None,
            "ensure_dirs_called": False,
            "stage_called": False,
            "caller_loc_forwarded": False,
            "err_message": None,
            "leaked_allocs": 0,
        }
    rmp = is_rmp_path(path)
    codec = "rmp" if rmp else "json"
    inject_ser = case.get("inject_ser_err")
    if inject_ser is not None:
        detail = "synthetic json codec error" if inject_ser == "json" else "synthetic rmp codec error"
        return {
            "ok": False,
            "codec": codec,
            "payload_hex": None,
            "ensure_dirs_called": False,
            "stage_called": False,
            "caller_loc_forwarded": False,
            "err_message": "savep %s: %s" % (path, detail),
            "leaked_allocs": 0,
        }
    if case["ensure_dirs_err"]:
        return {
            "ok": False,
            "codec": codec,
            "payload_hex": None,
            "ensure_dirs_called": True,
            "stage_called": False,
            "caller_loc_forwarded": False,
            "err_message": "ensure_dirs_err",
            "leaked_allocs": 0,
        }
    payload = encode_rmp_alert(case["threshold"]) if rmp else (
        '{\n  "bucket_limit_mult_threshold": %d\n}' % case["threshold"]
    ).encode("utf-8")
    return {
        "ok": not case["stage_err"],
        "codec": codec,
        "payload_hex": payload.hex(),
        "ensure_dirs_called": True,
        "stage_called": True,
        "caller_loc_forwarded": True,
        "err_message": "stage_err" if case["stage_err"] else None,
        "leaked_allocs": 0,
    }


def emulate_case(image: x.Image, case: dict, patches: dict[int, int] | None = None,
                 out_fill: int = 0xA5) -> tuple[dict, set[int], int]:
    tgt = case["target"]
    if tgt == "rwlock_drain":
        return emulate_drain(image, case, patches=patches, out_fill=out_fill)
    if tgt == "delay_report_frame":
        return emulate_frame(image, case, patches=patches, out_fill=out_fill)
    require(tgt == "alert_savep", "unknown target: %r" % tgt)
    return emulate_savep(image, case, patches=patches, out_fill=out_fill)


def build_cases() -> list[dict]:
    cases: list[dict] = []
    t_base = ts_dict(2026, 3, 1, 2, 3, 4, 0)
    t_next = ts_dict(2026, 3, 1, 2, 3, 5, 123_000_000)
    t_day2 = ts_dict(2026, 3, 2, 0, 0, 0, 500_000_000)
    t_hr = ts_dict(2026, 3, 1, 3, 0, 0, 123_456_789)
    d_init = {"year": 2026, "month": 3, "day": 1}

    def ent_named(name: str, cnt: int, tot: float, mx: float) -> dict:
        return {"site_kind": "named", "name": name, "line": 0, "count": cnt,
                "total_bits": f64_bits(tot), "max_bits": f64_bits(mx)}

    def ent_caller(fln: str, line: int, cnt: int, tot: float, mx: float) -> dict:
        return {"site_kind": "caller", "name": fln, "line": line, "count": cnt,
                "total_bits": f64_bits(tot), "max_bits": f64_bits(mx)}

    def drain_case(cid: str, **kw) -> dict:
        base = {
            "id": cid,
            "target": "rwlock_drain",
            "cadence_due": True,
            "t1": t_base,
            "t2": t_next,
            "entries": [ent_named("alpha", 2, 1.25, 0.75)],
            "stream_present": True,
            "initial_date": d_init,
            "initial_hour": None,
            "initial_last_time": t_base,
            "rotation": None,
            "extra_flush_local": 0,
            "extra_flush_global": 0,
            "flush_err": False,
        }
        base.update(kw)
        return base

    # --- Group D: Target 1 (0x47718a0 rwlock_drain) ---
    cases.append(drain_case("d01_due_false_empty", cadence_due=False, entries=[]))
    cases.append(drain_case("d02_due_false_nonempty", cadence_due=False))
    cases.append(drain_case("d03_due_true_empty", cadence_due=True, entries=[]))
    cases.append(drain_case("d04_stream_none_no_rotation", stream_present=False, rotation=None))
    cases.append(drain_case("d05_stream_none_rotation_heap_path", stream_present=False,
                            rotation={"year": 2026, "month": 3, "day": 2, "hour": None, "path": "/tmp/d/20260302", "zero_cap": False}))
    cases.append(drain_case("d06_stream_none_rotation_zero_cap_path", stream_present=False,
                            rotation={"year": 2026, "month": 3, "day": 2, "hour": None, "path": "", "zero_cap": True}))
    cases.append(drain_case("d07_basic_named_no_rotation_no_flush"))
    cases.append(drain_case("d08_daily_rotation_open_before_drop",
                            t2=t_day2,
                            rotation={"year": 2026, "month": 3, "day": 2, "hour": None, "path": "/data/rw/20260302", "zero_cap": False}))
    cases.append(drain_case("d09_hourly_rotation_updates_hour",
                            initial_hour=2, t2=t_hr,
                            rotation={"year": 2026, "month": 3, "day": 1, "hour": 3, "path": "/data/rw/hourly/20260301/3", "zero_cap": False}))
    cases.append(drain_case("d10_flush_local0_global1_skips", extra_flush_local=0, extra_flush_global=1))
    cases.append(drain_case("d11_flush_local1_global0_skips", extra_flush_local=1, extra_flush_global=0))
    cases.append(drain_case("d12_flush_local1_global1_ok", extra_flush_local=1, extra_flush_global=1, flush_err=False))
    cases.append(drain_case("d13_flush_local2_noncanonical_global1_err_dropped",
                            extra_flush_local=2, extra_flush_global=1, flush_err=True))
    cases.append(drain_case("d14_flush_local255_global1_ok", extra_flush_local=255, extra_flush_global=1, flush_err=False))
    cases.append(drain_case("d15_caller_and_named_with_empty_key_and_escape",
                            entries=[
                                ent_named("", 1, 0.0, 0.0),
                                ent_named('a\n"', 2, 1.25, 0.75),
                                ent_caller("node/consensus/book.rs", 42, 7, 3.5, 1.5),
                                ent_named("z", 0, 0.0, 0.0),
                            ]))
    cases.append(drain_case("d16_collision_caller_vs_named_last_wins",
                            entries=[
                                ent_caller("a/b", 7, 3, 6.0, 4.0),
                                ent_named("a:b:7", 9, 1.5, 0.5),
                                ent_named("other", 1, 0.25, 0.25),
                            ]))
    # 21 distinct keys crossing the 20/21 sort_small -> sort_large dispatch threshold in 0x476be20.
    cases.append(drain_case("d17_21_keys_large_sort_small_l1map",
                            entries=[ent_caller("src/p", 20 - i, i + 1, 0.5 * i, 0.25 * i) for i in range(21)]))
    # 65 distinct keys promoting L1Map::Small -> L1Map::Large (BTreeMap) + native 0x4766510 drop!
    cases.append(drain_case("d18_65_keys_promotes_to_large_btree_and_drops",
                            entries=[ent_named("reader_%02d" % i, i, 0.125 * i, 0.0625 * i) for i in range(65)]))
    # 66 keys with empty key inside Large BTreeMap (tests cap==0 skip at 0x4771cd6 in BTreeMap drop!).
    cases.append(drain_case("d19_66_keys_large_btree_with_empty_key",
                            entries=[ent_named("", 0, 0.0, 0.0)] + [
                                ent_named("k_%02d" % i, i + 1, 0.5, 0.25) for i in range(65)
                            ]))

    # --- Group F: Target 2 (0x47744e0 delay_report_frame standalone) ---
    def frame_case(cid: str, **kw) -> dict:
        base = {
            "id": cid,
            "target": "delay_report_frame",
            "now": t_base,
            "map_kind": "small",
            "small_cap": 4,
            "small_head": 0,
            "entries": [],
            "inject_err": None,
        }
        base.update(kw)
        return base

    cases.append(frame_case("f01_small_empty", entries=[]))
    cases.append(frame_case("f02_large_empty", map_kind="large", entries=[]))
    cases.append(frame_case("f03_small_unwrapped_basic",
                            entries=[
                                ['a\n"', 2, f64_bits(1.25), f64_bits(0.75)],
                                ["z", 0, f64_bits(0.0), f64_bits(0.0)],
                            ]))
    cases.append(frame_case("f04_small_nonzero_head_unwrapped",
                            small_cap=8, small_head=2,
                            entries=[
                                ["b", 1, f64_bits(0.5), f64_bits(0.5)],
                                ["c", 2, f64_bits(1.0), f64_bits(0.5)],
                                ["d", 3, f64_bits(1.5), f64_bits(0.5)],
                            ]))
    # Representation-independence twins: Small unwrapped == Small wrapped == Large height-0 BTree!
    twin_rows = [
        ["k0", 10, f64_bits(2.5), f64_bits(1.25)],
        ["k1", 20, f64_bits(5.0), f64_bits(2.5)],
        ["k2", 30, f64_bits(7.5), f64_bits(3.75)],
        ["k3", 40, f64_bits(10.0), f64_bits(5.0)],
        ["k4", 50, f64_bits(12.5), f64_bits(6.25)],
    ]
    cases.append(frame_case("f05_twin_small_unwrapped", small_cap=8, small_head=0, entries=twin_rows))
    cases.append(frame_case("f06_twin_small_wrapped", small_cap=6, small_head=4, entries=twin_rows))
    cases.append(frame_case("f07_twin_large_btree_h0", map_kind="large", entries=twin_rows))
    # Height-1 multi-leaf BTreeMap (65 entries) vs Small 65 entries.
    rows_65 = [["reader_%02d" % i, i, f64_bits(0.25 * i), f64_bits(0.125 * i)] for i in range(65)]
    cases.append(frame_case("f08_large_btree_65_rows", map_kind="large", entries=rows_65))
    cases.append(frame_case("f09_small_65_rows", small_cap=65, small_head=0, entries=rows_65))
    # Escaped strings, control bytes, UTF-8, and non-finite / negative-zero / u64::MAX values.
    cases.append(frame_case("f10_escapes_utf8_and_u64_max",
                            now=ts_dict(2026, 12, 31, 23, 59, 59, 999_999_999),
                            small_cap=4, small_head=0,
                            entries=[
                                ['\x00\x08\x0c\n\r\t"\\', (1 << 64) - 1, f64_bits(-0.0), f64_bits(1.5)],
                                ["読者/path", 42, f64_bits(0.000125), f64_bits(1e20)],
                            ]))
    cases.append(frame_case("f11_nonfinite_nan_inf_serialize_as_null",
                            now=ts_dict(2026, 6, 15, 12, 30, 45, 500_000),
                            small_cap=4, small_head=0,
                            entries=[
                                ["inf_pos", 1, 0x7FF0000000000000, 0xFFF0000000000000],
                                ["nan_val", 2, 0x7FF8000000000001, f64_bits(0.5)],
                            ]))
    # Exact 128-byte buffer growth triggers inside 0x47744e0:
    # Base line without key: '["2026-03-01T02:03:04",[["",{"n":0,"total":0.0,"max":0.0}]]]' -> len = 60 before '\n' (59 before ']').
    # Need len == 128 right before ']' => key len = 128 - 59 = 69 -> triggers 0x477475a (vec_reserve_a)!
    cases.append(frame_case("f12_exact_cap128_grow_before_rbracket",
                            small_cap=2, small_head=0,
                            entries=[["a" * 69, 0, f64_bits(0.0), f64_bits(0.0)]]))
    # Need len == 127 right before ']', so len == 128 right before '\n' => key len = 68 -> triggers 0x477477b (vec_reserve_b)!
    cases.append(frame_case("f13_exact_cap128_grow_before_lf",
                            small_cap=2, small_head=0,
                            entries=[["b" * 68, 0, f64_bits(0.0), f64_bits(0.0)]]))
    # Serializer error paths inside 0x47744e0 (covering 0x4774641..0x47746a1 + native 0x4775060).
    cases.append(frame_case("f14_timestamp_ser_err_io_tag1",
                            inject_err={"where": "timestamp", "err_tag": 1, "zero_cap": False}))
    cases.append(frame_case("f15_map_ser_err_heap_msg_tag0",
                            inject_err={"where": "map", "err_tag": 0, "zero_cap": False}))
    cases.append(frame_case("f16_map_ser_err_empty_msg_tag0_cap0",
                            inject_err={"where": "map", "err_tag": 0, "zero_cap": True}))
    cases.append(frame_case("f17_map_ser_err_static_tag2",
                            inject_err={"where": "map", "err_tag": 2, "zero_cap": False}))

    # --- Group A: Target 3 (0x4773b90 alert_savep) ---
    def savep_case(cid: str, path: str, threshold: int = 100, **kw) -> dict:
        base = {
            "id": cid,
            "target": "alert_savep",
            "path": path,
            "threshold": threshold,
            "ensure_dirs_err": False,
            "stage_err": False,
            "inject_ser_err": None,
        }
        base.update(kw)
        return base

    cases.append(savep_case("a01_dev_null_skip", "/dev/null", 100))
    cases.append(savep_case("a02_near_dev_null_byte8_diff", "/dev/nulx", 100))
    cases.append(savep_case("a03_near_dev_null_prefix_diff", "xdev/null", 100))
    cases.append(savep_case("a04_json_default_100", "/home/node/file_mod_time_tracker/ip_rate_limiter_alert_config.json", 100))
    cases.append(savep_case("a05_json_zero", "config.json", 0))
    cases.append(savep_case("a06_json_u64_max", "dir/config.JSON", (1 << 64) - 1))
    cases.append(savep_case("a07_json_empty_path", "", 42))
    cases.append(savep_case("a08_json_root_slash", "/", 42))
    cases.append(savep_case("a09_json_parent_dotdot", "dir/..", 42))
    cases.append(savep_case("a10_json_bare_dotdot", "..", 42))
    cases.append(savep_case("a11_json_two_byte_name", "dir/ab", 42))
    cases.append(savep_case("a12_json_no_dot", "dir/alert_config", 42))
    cases.append(savep_case("a13_json_dotfile_rmp", "dir/.rmp", 100))
    cases.append(savep_case("a14_json_trailing_dot", "dir/limit.rmp.", 100))
    cases.append(savep_case("a15_json_double_ext_rmp_json", "dir/limit.rmp.json", 100))
    cases.append(savep_case("a16_rmp_lower_fixint_0", "dir/limit.rmp", 0))
    cases.append(savep_case("a17_rmp_mixed_case_fixint_100", "/tmp/cfg/limit.RmP", 100))
    cases.append(savep_case("a18_rmp_upper_fixint_127", "a.b.RMP", 127))
    cases.append(savep_case("a19_rmp_u8_128", "limit.rMp", 128))
    cases.append(savep_case("a20_rmp_u8_255", "limit.rmp", 255))
    cases.append(savep_case("a21_rmp_u16_256", "limit.rmp", 256))
    cases.append(savep_case("a22_rmp_u16_65535", "limit.rmp", 65535))
    cases.append(savep_case("a23_rmp_u32_65536", "limit.rmp", 65536))
    cases.append(savep_case("a24_rmp_u32_max", "limit.rmp", 0xFFFFFFFF))
    cases.append(savep_case("a25_rmp_u64_1shl32", "limit.rmp", 1 << 32))
    cases.append(savep_case("a26_rmp_u64_max", "limit.rmp", (1 << 64) - 1))
    cases.append(savep_case("a27_ensure_dirs_err_json", "blocked/cfg.json", 100, ensure_dirs_err=True))
    cases.append(savep_case("a28_ensure_dirs_err_rmp", "blocked/cfg.rmp", 100, ensure_dirs_err=True))
    cases.append(savep_case("a29_stage_err_json", "out/cfg.json", 100, stage_err=True))
    cases.append(savep_case("a30_stage_err_rmp", "out/cfg.rmp", 100, stage_err=True))
    # Serializer error paths inside 0x4773b90 (covering 0x4773e17..0x4773e93 + native 0x4773ef0 / 0x4773fc0).
    cases.append(savep_case("a31_ser_err_json", "err/cfg.json", 100, inject_ser_err="json"))
    cases.append(savep_case("a32_ser_err_rmp_map_len", "err/cfg.rmp", 100, inject_ser_err="rmp_map_len"))
    cases.append(savep_case("a33_ser_err_rmp_str", "err/cfg.rmp", 100, inject_ser_err="rmp_str"))
    cases.append(savep_case("a34_ser_err_rmp_uint", "err/cfg.rmp", 100, inject_ser_err="rmp_uint"))

    return cases


def verify_readelf_fdes() -> int:
    readelf = shutil.which("readelf")
    require(readelf is not None, "GNU readelf not found on PATH (prepend /opt/homebrew/opt/binutils/bin)")
    ver = subprocess.check_output([readelf, "--version"], text=True, stderr=subprocess.STDOUT)
    require("GNU readelf" in ver, "expected GNU readelf, got: %s" % ver.splitlines()[0])
    out = subprocess.check_output([readelf, "-wf", str(x.BINARY)], text=True, stderr=subprocess.DEVNULL)
    pat = re.compile(r"pc=([0-9a-fA-F]+)\.\.([0-9a-fA-F]+)")
    wanted = set(ALL_FDES.keys())
    found: dict[int, tuple[int, int]] = {}
    for line in out.splitlines():
        if "FDE " not in line or "pc=" not in line:
            continue
        m = pat.search(line)
        if m:
            s = int(m.group(1), 16)
            if s in wanted:
                found[s] = (s, int(m.group(2), 16))
    for entry, (start, end, name) in ALL_FDES.items():
        require(found.get(entry) == (start, end),
                "GNU readelf FDE mismatch for %s (%#x): got %r expected (%#x, %#x)"
                % (name, entry, found.get(entry), start, end))
    return len(ALL_FDES)


def verify_static(image: x.Image) -> tuple[dict[int, int], int, int]:
    insn_counts: dict[int, int] = {}
    for entry, (start, end, name) in ALL_FDES.items():
        got = image.exact_fde(entry)
        require(got == (start, end), "FDE mismatch for %s (%#x): got %r" % (name, entry, got))
        if entry in TARGET_FDES or entry in HELPER_FDES:
            rows = x.decode_range(image, start, end)
            insn_counts[entry] = len(rows)
    readelf_n = verify_readelf_fdes()

    # Verify RELATIVE & GLOB_DAT relocations.
    rel = image.relative()
    for slot, dest in RELATIVE_SLOTS.items():
        require(rel.get(slot) == dest, "RELATIVE slot %#x: expected %#x, got %r" % (slot, dest, rel.get(slot)))
    reloc_kinds = {slot: kind for slot, kind, _, _ in image.relocations()}
    for slot, sym in GLOB_DAT_SLOTS.items():
        require(reloc_kinds.get(slot) == 6, "expected R_X86_64_GLOB_DAT at %#x (%s)" % (slot, sym))

    # Verify direct E8 callers & RELATIVE refs to the 3 primary targets.
    text_va, text = image.text_bytes()
    e8_callers: dict[int, list[tuple[int, tuple[int, int]]]] = {t: [] for t in TARGET_FDES}
    pos = 0
    while True:
        idx = text.find(b"\xe8", pos)
        if idx == -1:
            break
        if idx + 5 <= len(text):
            rel32 = struct.unpack_from("<i", text, idx + 1)[0]
            va = text_va + idx
            dst = va + 5 + rel32
            if dst in e8_callers:
                e8_callers[dst].append((va, image.fde(va)))
        pos = idx + 1
    require(e8_callers[FN_DRAIN] == [], "unexpected E8 callers of 0x47718a0: %r" % (e8_callers[FN_DRAIN],))
    require(e8_callers[FN_FRAME] == [(0x4771AF3, (0x47718A0, 0x4771DB9))],
            "unexpected E8 callers of 0x47744e0: %r" % (e8_callers[FN_FRAME],))
    require(e8_callers[FN_SAVEP] == [(0x477DF30, (0x477DEA0, 0x477E298))],
            "unexpected E8 callers of 0x4773b90: %r" % (e8_callers[FN_SAVEP],))
    require(sorted(s for s, d in rel.items() if d == FN_DRAIN) == [0x64E70A0], "0x47718a0 RELATIVE refs changed")
    require(sorted(s for s, d in rel.items() if d == FN_FRAME) == [], "0x47744e0 RELATIVE refs changed")
    require(sorted(s for s, d in rel.items() if d == FN_SAVEP) == [], "0x4773b90 RELATIVE refs changed")

    # Verify pinned .rodata bytes and Location anchors.
    for va, expected in PINNED_RODATA_BYTES.items():
        got = raw_bytes(image, va, len(expected))
        require(got == expected, "rodata mismatch at %#x: got %r expected %r" % (va, got, expected))
    for va, expected_loc in PINNED_LOCATIONS.items():
        got_loc = image.location(va, rel)
        require(got_loc == expected_loc, "Location mismatch at %#x: got %r expected %r" % (va, got_loc, expected_loc))

    # Verify every ELF mutant against raw ELF bytes AND GNU objdump (for .text).
    objdump = shutil.which("objdump")
    require(objdump is not None, "GNU objdump not found on PATH")
    od_ver = subprocess.check_output([objdump, "--version"], text=True, stderr=subprocess.STDOUT)
    require("GNU objdump" in od_ver, "expected GNU objdump, got: %s" % od_ver.splitlines()[0])

    objdump_verified = 0
    for kind, patch_va, old_b, new_b, anchor_va, expected_hex, desc in ELF_MUTANTS:
        expected_bytes = bytes.fromhex(expected_hex)
        got_bytes = raw_bytes(image, anchor_va, len(expected_bytes))
        require(got_bytes == expected_bytes,
                "ELF mutant bytes mismatch at %#x (%s): got %s" % (anchor_va, desc, got_bytes.hex()))
        require(image.blob[image.offset(patch_va)] == old_b,
                "ELF mutant patch byte mismatch at %#x (%s)" % (patch_va, desc))
        require(old_b != new_b, "ELF mutant is a no-op at %#x" % patch_va)
        if kind == "text":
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
            require(len(matched) == 1, "GNU objdump did not anchor %#x (%s)" % (anchor_va, desc))
            hex_tokens = " ".join("%02x" % b for b in expected_bytes)
            require(hex_tokens in matched[0], "GNU objdump bytes mismatch at %#x: %s" % (anchor_va, matched[0]))
            objdump_verified += 1
        else:
            # Verify .rodata section contents via GNU objdump -s.
            out = subprocess.check_output(
                [
                    objdump, "-s",
                    "--start-address=%#x" % anchor_va,
                    "--stop-address=%#x" % (anchor_va + len(expected_bytes)),
                    str(x.BINARY),
                ],
                text=True,
                stderr=subprocess.DEVNULL,
            )
            require(expected_hex in out.replace(" ", "").lower(),
                    "GNU objdump -s mismatch at %#x (%s)" % (anchor_va, desc))
            objdump_verified += 1

    return insn_counts, readelf_n, objdump_verified


def run_rust_mutants() -> list[str]:
    """Run all surgical Rust mutants in an isolated temp copy (never mutating worktree)."""
    with tempfile.TemporaryDirectory(prefix="re012-i3911-trio-mut-") as tmpdir:
        tmp = pathlib.Path(tmpdir)
        tmp_src = tmp / "src"
        tmp_src.mkdir()
        for entry in (ROOT / "src").iterdir():
            if entry.name == "net-utils":
                continue
            (tmp_src / entry.name).symlink_to(entry)
        dst_net = tmp_src / "net-utils"
        shutil.copytree(ROOT / "src" / "net-utils", dst_net, ignore=shutil.ignore_patterns("target"))
        (tmp / "research").symlink_to(ROOT / "research")
        target_dir = tmp / "target"
        manifest = dst_net / "Cargo.toml"

        def run_cargo(extra_args: list[str]) -> tuple[int, str]:
            proc = subprocess.run(
                [
                    "cargo", "test",
                    "--manifest-path", str(manifest),
                    "--offline", "--locked",
                    "--target-dir", str(target_dir),
                    *extra_args,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            return proc.returncode, proc.stdout

        # Baseline under --features tcp-reports,rate-files.
        base_rc, base_out = run_cargo([
            "--features", "tcp-reports,rate-files",
            "--test", "rwlock_drain_delay_alert_emulation_115",
        ])
        require(base_rc == 0 and "test result: ok." in base_out,
                "isolated Rust baseline failed (rc=%d):\n%s" % (base_rc, base_out))

        killed: list[str] = []
        for rel_file, feat_args, test_args, name, target, replacement in RUST_MUTANTS:
            rs_path = dst_net / rel_file
            orig = rs_path.read_text(encoding="utf-8")
            count = orig.count(target)
            require(count == 1, "Rust mutant %s in %s matched %d times (expected 1)" % (name, rel_file, count))
            require(target != replacement, "Rust mutant %s is a no-op" % name)
            rs_path.write_text(orig.replace(target, replacement, 1), encoding="utf-8")
            try:
                rc, out = run_cargo([*feat_args, *test_args])
            finally:
                rs_path.write_text(orig, encoding="utf-8")
            require(rc == 101 and "test result: FAILED." in out,
                    "Rust mutant %s survived or failed to compile (rc=%d):\n%s" % (name, rc, out))
            killed.append(name)
        return killed


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Verify vectors, model, ELF and Rust mutants (default)")
    mode.add_argument("--write", action="store_true", help="Write vectors.jsonl then verify everything")
    parser.add_argument("--skip-rust-mutants", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()

    image = x.load_image(x.BINARY, SHA256)
    insn_counts, readelf_n, objdump_verified = verify_static(image)

    cases = build_cases()
    results: list[dict] = []
    seen_all: set[int] = set()
    total_steps = 0
    for case in cases:
        actual, seen, steps = emulate_case(image, case)
        expected = model_case(case)
        require(actual == expected, "model mismatch on %s:\n  actual:   %r\n  expected: %r"
                % (case["id"], actual, expected))
        seen_all |= seen
        total_steps += steps
        results.append({"case": case, "expected": actual})

    by_id = {r["case"]["id"]: r["expected"] for r in results}
    # Representation-independence checks (Small unwrapped == Small wrapped == Large height-0 & 65-row).
    require(by_id["f05_twin_small_unwrapped"] == by_id["f06_twin_small_wrapped"] == by_id["f07_twin_large_btree_h0"],
            "representation mismatch on 5-row delay report twins")
    require(by_id["f08_large_btree_65_rows"] == by_id["f09_small_65_rows"],
            "representation mismatch on 65-row delay report twins")

    # Report exact unvisited instructions in the 3 primary targets (strict allowlist enforced below).
    # First check what is unvisited in each target and enforce exact provably-unreachable sets!
    excluded_sets: dict[int, tuple[set[int], str]] = {}
    for entry, (start, end, name) in TARGET_FDES.items():
        insns = x.decode_range(image, start, end)
        unvisited = [r.va for r in insns if r.va not in seen_all]
        excluded_sets[entry] = (set(unvisited), name)

    # Exact unreachable allowlists for the 3 primary targets:
    # 1) 0x47718a0 (rwlock_drain, 289 total = 248 reachable + 41 excluded):
    #    - 0x4771945 (1): bucket_mask==0 branch when items!=0 (impossible in valid SwissTable)
    #    - 0x4771c12..=0x4771c3a (14, incl. pad 0x4771c1f): wrapped VecDeque second-slice drop
    #      (0x476be20 always yields head==0)
    #    - 0x4771c6a..=0x4771c6c (2): empty BTreeMap drop (0x476be20 promotes to Large only when len > 64)
    #    - 0x4771ca9, 0x4771d21 (2): alignment NOPs
    #    - >= 0x4771d51 (22): EH unwind landing pads
    # 2) 0x47744e0 (delay_report_frame, 203 total = 173 reachable + 30 excluded):
    #    - 0x4774734 (1): cap==0 skip on Vec initialized with with_capacity(128)
    #    - 0x4774739..=0x4774755 (7): Vec::push(',') grow when len==128 right after <=34-byte NaiveDateTime
    #    - >= 0x47747a4 (22): OOM handle_alloc_error + EH unwind landing pads
    # 3) 0x4773b90 (alert_savep, 205 total = 181 reachable + 24 excluded):
    #    - >= 0x4773e98 (24): OOM handle_alloc_error + EH unwind landing pads
    #      (all body paths, including 0x4773e4f..0x4773e65 rmp error buffer-free, are covered)
    expected_excluded = {
        FN_DRAIN: (
            {0x4771945, 0x4771C1F, 0x4771CA9, 0x4771D21, 0x4771C6A, 0x4771C6C}
            | {r.va for r in x.decode_range(image, 0x47718A0, 0x4771DB9) if 0x4771C12 <= r.va <= 0x4771C3A}
            | {r.va for r in x.decode_range(image, 0x47718A0, 0x4771DB9) if r.va >= 0x4771D51}
        ),
        FN_FRAME: (
            {0x4774734}
            | {r.va for r in x.decode_range(image, 0x47744E0, 0x47747F7) if 0x4774739 <= r.va <= 0x4774755}
            | {r.va for r in x.decode_range(image, 0x47744E0, 0x47747F7) if r.va >= 0x47747A4}
        ),
        FN_SAVEP: (
            {r.va for r in x.decode_range(image, 0x4773B90, 0x4773EEE) if r.va >= 0x4773E98}
        ),
    }

    for entry, (start, end, name) in TARGET_FDES.items():
        got_unv = excluded_sets[entry][0]
        exp_unv = expected_excluded[entry]
        require(got_unv == exp_unv,
                "coverage mismatch in %s (%#x):\n  extra unvisited: %s\n  unexpectedly hit: %s" % (
                    name, entry,
                    [hex(v) for v in sorted(got_unv - exp_unv)],
                    [hex(v) for v in sorted(exp_unv - got_unv)],
                ))

    # Caller-buffer poison independence across ALL vectors (0x00 and 0xCC vs 0xA5).
    for poison_byte in (0x00, 0xCC):
        for row in results:
            got, _, _ = emulate_case(image, row["case"], out_fill=poison_byte)
            require(got == row["expected"],
                    "poison 0x%02x changed result on %s" % (poison_byte, row["case"]["id"]))

    # Write / verify vectors.jsonl.
    jsonl_lines = [json.dumps(row, sort_keys=True, separators=(",", ":")) for row in results]
    jsonl_bytes = ("\n".join(jsonl_lines) + "\n").encode("utf-8")
    vectors_path = HERE / "vectors.jsonl"
    if args.write:
        vectors_path.write_bytes(jsonl_bytes)
    require(vectors_path.is_file(), "missing vectors.jsonl (run with --write first)")
    require(vectors_path.read_bytes() == jsonl_bytes, "vectors.jsonl differs from fresh #115 emulation")
    vectors_sha = hashlib.sha256(jsonl_bytes).hexdigest()

    # Surgical ELF mutants: 100% KILLED purely semantically (fault_kills == 0).
    elf_killed: list[tuple[int, str, str]] = []
    fault_kills = 0
    for _kind, patch_va, _old_b, new_b, _anchor_va, _hex, desc in ELF_MUTANTS:
        patch = {patch_va: new_b}
        killed_by = None
        for row in results:
            case = row["case"]
            try:
                got, _, _ = emulate_case(image, case, patches=patch)
            except (x.Halt, x.Panicked, x.EvidenceError, AssertionError, ValueError, UnicodeDecodeError):
                # Do NOT count fault kills; keep searching for a pure semantic kill!
                continue
            if got != row["expected"]:
                killed_by = case["id"]
                break
        if killed_by is None:
            fault_kills += 1
            raise AssertionError("ELF mutant at %#x (%s) had no semantic kill" % (patch_va, desc))
        elf_killed.append((patch_va, desc, killed_by))
    require(fault_kills == 0, "expected fault_kills=0, got %d" % fault_kills)

    rust_killed = [] if args.skip_rust_mutants else run_rust_mutants()

    n_drain = sum(1 for r in results if r["case"]["target"] == "rwlock_drain")
    n_frame = sum(1 for r in results if r["case"]["target"] == "delay_report_frame")
    n_savep = sum(1 for r in results if r["case"]["target"] == "alert_savep")

    print("target: artifacts/node/115/hl-node sha256=%s" % SHA256)
    print("exact_fdes: %d/%d verified (target=%d, helper=%d, leaf=%d, readelf_verified=%d/%d)" % (
        len(ALL_FDES), len(ALL_FDES), len(TARGET_FDES), len(HELPER_FDES), len(LEAF_FDES), readelf_n, len(ALL_FDES)))
    print("callers: 0x47718a0(e8=0,rel=0x64e70a0) 0x47744e0(e8=0x4771af3,rel=0) 0x4773b90(e8=0x477df30,rel=0)")
    print("anchors: relative_slots=%d/%d, glob_dat=%d/%d, rodata_bytes=%d/%d, locations=%d/%d" % (
        len(RELATIVE_SLOTS), len(RELATIVE_SLOTS), len(GLOB_DAT_SLOTS), len(GLOB_DAT_SLOTS),
        len(PINNED_RODATA_BYTES), len(PINNED_RODATA_BYTES), len(PINNED_LOCATIONS), len(PINNED_LOCATIONS)))
    print("vectors: %d (drain=%d, frame=%d, savep=%d), total_steps=%d, sha256=%s" % (
        len(results), n_drain, n_frame, n_savep, total_steps, vectors_sha))
    print("poison_independence: %d/%d vectors identical across 0xA5/0x00/0xCC" % (len(results), len(results)))
    for entry, (start, end, name) in TARGET_FDES.items():
        total_i = insn_counts[entry]
        hit = sum(1 for va in seen_all if start <= va < end)
        reach = total_i - len(expected_excluded[entry])
        print("coverage: %#x %s %d/%d insns (%d/%d reachable, %d B)" % (
            entry, name, hit, total_i, hit, reach, end - start))
    print("elf_mutants: %d/%d KILLED (objdump_verified=%d/%d, fault_kills=%d)" % (
        len(elf_killed), len(ELF_MUTANTS), objdump_verified, len(ELF_MUTANTS), fault_kills))
    for patch_va, desc, killed_by in elf_killed:
        print("  elf_mutant %#x KILLED by %s (%s)" % (patch_va, killed_by, desc))
    if not args.skip_rust_mutants:
        print("rust_mutants: %d/%d KILLED (rc=101, test result: FAILED.)" % (len(rust_killed), len(RUST_MUTANTS)))
        for name in rust_killed:
            print("  rust_mutant %s KILLED" % name)
    print("STATUS: PASS")


if __name__ == "__main__":
    main()
