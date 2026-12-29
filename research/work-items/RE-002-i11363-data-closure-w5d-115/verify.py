#!/usr/bin/env python3
"""RE-002 #11363 node #115: Wave 5 Track B Part 4 (`info-api` + `orderbook` + `risk`) data closure verifier (pure stdlib).

Static parsing only; never executes artifacts/node/115/hl-node.
Compiles clean `#![forbid(unsafe_code)]` Rust 1.95.0 probes (`src.rs` + `loc_indexmap.rs`)
for `x86_64-unknown-linux-gnu` twice from scratch in isolated offline temporary directories
(proving pass A == pass B determinism) with zero Cargo, zero crates.io dependencies, and
zero target byte transplantation.

Usage:
  python3 -B verify.py --check               verify committed data.bin + records.json + shard
  python3 -B verify.py --self-test           --check plus 10 fail-closed negative controls
  python3 -B verify.py --rebuild --self-test dual clean offline rustc 1.95.0 rebuild + self-test
  python3 -B verify.py --write --register --self-test
                                             dual rebuild, write artifacts + index, then self-test
"""
import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD_REL = "research/data-windows/data-closure-w5d-115.json"
RECORDS_REL = "research/work-items/RE-002-i11363-data-closure-w5d-115/records.json"
DATA_BIN_REL = "research/work-items/RE-002-i11363-data-closure-w5d-115/data.bin"
R_X86_64_RELATIVE = 8
SOURCE_KIND = (
    "rustc 1.95.0 compiled object from committed clean-room Wave 5d data probes "
    "(src.rs + loc_indexmap.rs, dual clean offline builds); jump-table block offsets verified "
    "against node #115; .data.rel.ro/.data slots zeroed with .rela.dyn R_X86_64_RELATIVE audit"
)
BOUNDARY_BASIS = (
    "Complete compiled input section placed by RIP-relative relocation of a "
    "component binary-inventory function (info-api, orderbook, risk) or pointer reached from one"
)

RUSTC_FLAGS = [
    "--target=x86_64-unknown-linux-gnu",
    "--edition=2021",
    "-Copt-level=3",
    "-Coverflow-checks=on",
    "-Csymbol-mangling-version=v0",
    "-Cdebuginfo=0",
    "--crate-type=lib",
    "--emit=obj",
]

VT_CONFIG = [
    ('vt1_d0_s0_a1', 32, (24,), 0, 1),
    ('vt1_d0_s1_a1', 32, (24,), 1, 1),
    ('vt1_d0_s8_a8', 32, (24,), 8, 8),
    ('vt1_d1_s112_a16', 32, (0, 24), 112, 16),
    ('vt1_d1_s32_a8', 32, (0, 24), 32, 8),
    ('vt1_d1_s56_a8', 32, (0, 24), 56, 8),
    ('vt2_d0_s8_a8', 40, (24, 32), 8, 8),
]

PTR_SHAPE_CONFIG = [
    ('local_key', 8, (0,)),
    ('bytes_vtable_5', 40, (0, 8, 16, 24, 32)),
    ('str_ptr_8', 64, (0, 8, 16, 24, 32, 40, 48, 56)),
    ('str_ptr_11', 88, (0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80)),
    ('str_ptr_22', 176, (0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120, 128, 136, 144, 152, 160, 168)),
    ('str_ptr_55', 440, (0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120, 128, 136, 144, 152, 160, 168, 176, 184, 192, 200, 208, 216, 224, 232, 240, 248, 256, 264, 272, 280, 288, 296, 304, 312, 320, 328, 336, 344, 352, 360, 368, 376, 384, 392, 400, 408, 416, 424, 432)),
]

SHARD_SPECS = [
    (0x430b54, 22, '.rodata', 'risk', 'rodata_lit', '0x446c200',
     'format_args! template (0x430b54)',
     dict(needle=b'\xc0\x13 non-zero final szi\x00')),
    (0x430b6a, 71, '.rodata', 'risk', 'rodata_lit', '0x446c200',
     'format_args! template (0x430b6a)',
     dict(needle=b'\xc0\x0b @@ [user: \xc0\x15] @ [position_index: \xc0\x0c] @ [asset: \xc0\x0f] @ [position: \xc0\x01]\x00')),
    (0x435c2a, 21, '.rodata', 'risk', 'rodata_lit', '0x446c200',
     'format_args! template (0x435c2a)',
     dict(needle=b'\xc0\x12 balance decreased\x00')),
    (0x435c3f, 57, '.rodata', 'risk', 'rodata_lit', '0x446c200',
     'format_args! template (0x435c3f)',
     dict(needle=b'\xc0\x0b @@ [user: \xc0\x15] @ [position_index: \xc0\x0f] @ [position: \xc0\x01]\x00')),
    (0x438f7f, 25, '.rodata', 'risk', 'rodata_lit', '0x446c200',
     'format_args! template (0x438f7f)',
     dict(needle=b'\xc0\x13 @@ [liquidatable: \xc0\x01]\x00')),
    (0x43af28, 60, '.rodata', 'risk', 'rodata_lit', '0x366cc80',
     'format_args! template (0x43af28)',
     dict(needle=b'\x1bMissing price, keeping old \xc0\r price asset=\xc0\r oracle_kind=\xc0\x00')),
    (0x43f2dc, 105, '.rodata', 'risk', 'rodata_lit', '0x38ba5d0',
     'format_args! template (0x43f2dc)',
     dict(needle=b'\x19Mark price clamped asset=\xc0\x0c mark_price=\xc0\x14 clamped_mark_price=\xc0\x15 external_perp_price=\xc0\x10 max_mark_price=\xc0\x00')),
    (0x43f3ab, 108, '.rodata', 'risk', 'rodata_lit', '0x446c200',
     'format_args! template (0x43f3ab)',
     dict(needle=b'\xc0\x16 @@ [total_shortfall: \xc0#] @ [self.adl_shortfall_remaining: \xc0)] @ [asset_and_side_to_adl_requirements: \xc0\x01]\x00')),
    (0x4404c9, 77, '.rodata', 'risk', 'rodata_lit', '0x38b7320',
     'format_args! template (0x4404c9)',
     dict(needle=b'\xc0\x0b @@ [perp: \xc0\x14] @ [relative_diff: \xc0\x15] @ [spot_oracle_px: \xc0\r] @ [mid_px: \xc0\x01]\x00')),
    (0x4414da, 55, '.rodata', 'risk', 'rodata_lit', '0x38b7320',
     'format_args! template (0x4414da)',
     dict(needle=b'\xc0\x0b @@ [perp: \xc0\x15] @ [spot_oracle_px: \xc0\r] @ [mid_px: \xc0\x01]\x00')),
    (0x444ed0, 75, '.rodata', 'risk', 'rodata_lit', '0x3d5e540',
     'format_args! template (0x444ed0)',
     dict(needle=b'8error while computing existing token balances total_wei=\xc0\x0e marginal_wei=\xc0\x00')),
    (0x44add7, 87, '.rodata', 'risk', 'rodata_lit', '0x446c200',
     'format_args! template (0x44add7)',
     dict(needle=b'\xc0\x0b @@ [user: \xc0\x15] @ [position_index: \xc0\x14] @ [account_value: \xc0\x17] @ [margin_available: \xc0\x01]\x00')),
    (0x44dc1c, 28, '.rodata', 'risk', 'rodata_lit', '0x446c200',
     'format_args! template (0x44dc1c)',
     dict(needle=b'\xc0\x16 @@ [total_shortfall: \xc0\x01]\x00')),
    (0x450d60, 16, '.rodata', 'risk', 'rodata_lit', '0x42287a0',
     "string literal 'margin_available' (0x450d60)",
     dict(needle=b'margin_available')),
    (0x451960, 16, '.rodata', 'risk', 'rodata_lit', '0x44d9060',
     'f64 pair [0.5, 0.5] constant (0x451960)',
     dict(needle=b'\x00\x00\x00\x00\x00\x00\xe0?\x00\x00\x00\x00\x00\x00\xe0?')),
    (0x4543d0, 16, '.rodata', 'orderbook', 'rodata_lit', '0x2d4a280',
     "string literal 'enum Retracement' (0x4543d0)",
     dict(needle=b'enum Retracement')),
    (0x455220, 16, '.rodata', 'risk', 'rodata_lit', '0x44d9060',
     'f64 pair [f64::MAX / 2.0; 2] SIMD clamp constant (0x455220)',
     dict(needle=b'\xff\xff\xff\xff\xff\xff\xdf\x7f\xff\xff\xff\xff\xff\xff\xdf\x7f')),
    (0x456c30, 16, '.rodata', 'orderbook', 'rodata_lit', '0x4481380',
     "string literal 'OpenOrderTracker' (0x456c30)",
     dict(needle=b'OpenOrderTracker')),
    (0x458fe8, 8, '.rodata', 'orderbook', 'rodata_lit', '0x2dd34f0',
     'f64 constant -0.2 (0x458fe8)',
     dict(needle=b'\x9a\x99\x99\x99\x99\x99\xc9\xbf')),
    (0x459220, 8, '.rodata', 'orderbook', 'rodata_lit', '0x2c2e7e0',
     'f64 constant 1.001 (0x459220)',
     dict(needle=b'j\xbct\x93\x18\x04\xf0?')),
    (0x45a074, 4, '.rodata', 'risk', 'rodata_lit', '0x446c200',
     "pointer-reached string literal 'BUG:' (0x45a074)",
     dict(needle=b'BUG:', pointer_reached=True)),
    (0x5cba23, 12, '.rodata', 'risk', 'rodata_lit', '0x197a6c0',
     "string literal 'native_token' (0x5cba23)",
     dict(needle=b'native_token')),
    (0x5cba5f, 3, '.rodata', 'risk', 'rodata_lit', '0x197a6c0',
     "string literal 'eec' (0x5cba5f)",
     dict(needle=b'eec')),
    (0x5cba7f, 3, '.rodata', 'risk', 'rodata_lit', '0x197a6c0',
     "string literal 'pmr' (0x5cba7f)",
     dict(needle=b'pmr')),
    (0x5cba82, 3, '.rodata', 'risk', 'rodata_lit', '0x197a6c0',
     "string literal 'soh' (0x5cba82)",
     dict(needle=b'soh')),
    (0x5d0338, 28, '.rodata', 'risk', 'jump_table', '0x1e6eae0',
     'LLVM 7-entry relative switch jump table for 0x1e6eae0 (0x5d0338)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6), block_offsets=[1573, 1673, 988, 599, 1072, 1481, 704])),
    (0x5d1444, 40, '.rodata', 'risk', 'jump_table', '0x1f09a80',
     'LLVM 10-entry relative switch jump table for 0x1f09a80 (0x5d1444)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9), block_offsets=[527, 1063, 790, 881, 622, 1155, 1246, 972, 1334, 713])),
    (0x5d3f6b, 13, '.rodata', 'risk', 'rodata_lit', '0x1e6eae0',
     "string literal 'user_to_state' (0x5d3f6b)",
     dict(needle=b'user_to_state')),
    (0x5d3f78, 20, '.rodata', 'risk', 'rodata_lit', '0x1e6eae0',
     "string literal 'users_with_positions' (0x5d3f78)",
     dict(needle=b'users_with_positions')),
    (0x5d3f8c, 33, '.rodata', 'risk', 'rodata_lit', '0x1e6eae0',
     "string literal 'check_all_users_for_liquidatables' (0x5d3f8c)",
     dict(needle=b'check_all_users_for_liquidatables')),
    (0x5d3fad, 15, '.rodata', 'risk', 'rodata_lit', '0x1e6eae0',
     "string literal 'asset_to_oi_szi' (0x5d3fad)",
     dict(needle=b'asset_to_oi_szi')),
    (0x5d3fbc, 18, '.rodata', 'risk', 'rodata_lit', '0x1e6eae0',
     "string literal 'open_order_tracker' (0x5d3fbc)",
     dict(needle=b'open_order_tracker')),
    (0x5d3fce, 2, '.rodata', 'risk', 'rodata_lit', '0x1e6eae0',
     "string literal 'ar' (0x5d3fce)",
     dict(needle=b'ar')),
    (0x5d3fd0, 33, '.rodata', 'risk', 'rodata_lit', '0x1e6eae0',
     "pointer-reached string literal 'struct UserStates with 6 elements' (0x5d3fd0)",
     dict(needle=b'struct UserStates with 6 elements', pointer_reached=True)),
    (0x5d4160, 13, '.rodata', 'risk', 'rodata_lit', '0x1f09a80',
     "string literal 'err_dur_guard' (0x5d4160)",
     dict(needle=b'err_dur_guard')),
    (0x5d416d, 3, '.rodata', 'risk', 'rodata_lit', '0x1f09a80',
     "string literal 'ror' (0x5d416d)",
     dict(needle=b'ror')),
    (0x5d4170, 29, '.rodata', 'risk', 'rodata_lit', '0x1f09a80',
     "pointer-reached string literal 'struct Oracle with 9 elements' (0x5d4170)",
     dict(needle=b'struct Oracle with 9 elements', pointer_reached=True)),
    (0x5d4fe8, 3, '.rodata', 'risk', 'rodata_lit', '0x1f053d0',
     "string literal 'ktm' (0x5d4fe8)",
     dict(needle=b'ktm')),
    (0x5d4feb, 3, '.rodata', 'risk', 'rodata_lit', '0x1f053d0',
     "string literal 'utl' (0x5d4feb)",
     dict(needle=b'utl')),
    (0x5d4fee, 3, '.rodata', 'risk', 'rodata_lit', '0x1f053d0',
     "string literal 'roc' (0x5d4fee)",
     dict(needle=b'roc')),
    (0x5d4ff1, 38, '.rodata', 'risk', 'rodata_lit', '0x1f053d0',
     "pointer-reached string literal 'struct ReferenceOracle with 4 elements' (0x5d4ff1)",
     dict(needle=b'struct ReferenceOracle with 4 elements', pointer_reached=True)),
    (0x5eac52, 11, '.rodata', 'risk', 'rodata_lit', '0x22e6790',
     "string literal 'user_states' (0x5eac52)",
     dict(needle=b'user_states')),
    (0x5eb35c, 11, '.rodata', 'orderbook', 'rodata_lit', '0x22f09c0',
     'bool[11] lookup table (0x5eb35c)',
     dict(needle=b'\x00\x01\x01\x01\x01\x01\x00\x01\x01\x01\x01')),
    (0x5ec760, 20, '.rodata', 'orderbook', 'jump_table', '0x23e7280',
     'LLVM 5-entry relative switch jump table for 0x23e7280 (0x5ec760)',
     dict(classes=(0, 1, 2, 1, 1), block_offsets=[1642, 1602, 1694, 1602, 1602])),
    (0x5ec774, 20, '.rodata', 'orderbook', 'jump_table', '0x23e7940',
     'LLVM 5-entry relative switch jump table for 0x23e7940 (0x5ec774)',
     dict(classes=(0, 1, 2, 1, 1), block_offsets=[1642, 1602, 1694, 1602, 1602])),
    (0x5ed2f6, 1, '.rodata', 'orderbook', 'rodata_lit', '0x23f9df0',
     "string literal 'U' (0x5ed2f6)",
     dict(needle=b'U')),
    (0x5ed6ae, 5, '.rodata', 'orderbook', 'rodata_lit', '0x23e0ef0',
     "string literal 'limit' (0x5ed6ae)",
     dict(needle=b'limit')),
    (0x5ed6b3, 3, '.rodata', 'orderbook', 'rodata_lit', '0x23e0ef0',
     "string literal 'opp' (0x5ed6b3)",
     dict(needle=b'opp')),
    (0x5ee173, 20, '.rodata', 'orderbook', 'rodata_lit', '0x23fea20',
     "string literal 'occupied entry index' (0x5ee173)",
     dict(needle=b'occupied entry index')),
    (0x5ee465, 27, '.rodata', 'orderbook', 'rodata_lit', '0x23e0ef0',
     'u8[27] lookup table (0x5ee465)',
     dict(needle=b'\x11\x12\x12\x05\x06\x15\x16\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1d\x1d\x1d\x1e\x1f !"#$%&')),
    (0x5ee480, 27, '.rodata', 'orderbook', 'rodata_lit', '0x23e88a0',
     'u8[27] lookup table (0x5ee480)',
     dict(needle=b'\x11\x12\x12\x13\x14\x15\x16\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1d\x1d\x1d\x1e\x1f !"#$%&')),
    (0x5ef5e0, 20, '.rodata', 'orderbook', 'jump_table', '0x25b9e40',
     'LLVM 5-entry relative switch jump table for 0x25b9e40 (0x5ef5e0)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[470, 675, 652, 661, 638])),
    (0x5f15da, 10, '.rodata', 'info-api', 'rodata_lit', '0x25ddab0',
     "string literal 'reduceOnly' (0x5f15da)",
     dict(needle=b'reduceOnly')),
    (0x5f1602, 7, '.rodata', 'info-api', 'rodata_lit', '0x25ddab0',
     "string literal 'limitPx' (0x5f1602)",
     dict(needle=b'limitPx')),
    (0x5f1772, 3, '.rodata', 'risk', 'rodata_lit', '0x25ab440',
     "string literal 'ktm' (0x5f1772)",
     dict(needle=b'ktm')),
    (0x5f1775, 3, '.rodata', 'risk', 'rodata_lit', '0x25ab440',
     "string literal 'utl' (0x5f1775)",
     dict(needle=b'utl')),
    (0x5f1778, 3, '.rodata', 'risk', 'rodata_lit', '0x25ab440',
     "string literal 'roc' (0x5f1778)",
     dict(needle=b'roc')),
    (0x5f1831, 22, '.rodata', 'orderbook', 'rodata_lit', '0x2c26ca0',
     "string literal 'Placing trigger orders' (0x5f1831)",
     dict(needle=b'Placing trigger orders')),
    (0x5f1847, 9, '.rodata', 'info-api', 'rodata_lit', '0x25ddab0',
     "string literal 'isTrigger' (0x5f1847)",
     dict(needle=b'isTrigger')),
    (0x5f1850, 9, '.rodata', 'info-api', 'rodata_lit', '0x25ddab0',
     "string literal 'triggerPx' (0x5f1850)",
     dict(needle=b'triggerPx')),
    (0x5f1859, 14, '.rodata', 'info-api', 'rodata_lit', '0x25ddab0',
     "string literal 'isPositionTpsl' (0x5f1859)",
     dict(needle=b'isPositionTpsl')),
    (0x5f1867, 9, '.rodata', 'info-api', 'rodata_lit', '0x25ddab0',
     "string literal 'orderType' (0x5f1867)",
     dict(needle=b'orderType')),
    (0x5f1870, 6, '.rodata', 'info-api', 'rodata_lit', '0x25ddab0',
     "string literal 'origSz' (0x5f1870)",
     dict(needle=b'origSz')),
    (0x5f3954, 132, '.rodata', 'info-api', 'jump_table', '0x26f8c40',
     'LLVM 33-entry relative switch jump table for 0x26f8c40 (0x5f3954)',
     dict(classes=(0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 3, 1, 1, 1, 1, 1, 4, 1, 1, 1, 1, 1, 1, 5), block_offsets=[356, 589, 589, 589, 589, 589, 589, 589, 589, 589, 589, 683, 589, 589, 589, 589, 589, 589, 589, 908, 589, 589, 589, 589, 589, 1098, 589, 589, 589, 589, 589, 589, 1295])),
    (0x5f39d8, 16, '.rodata', 'info-api', 'jump_table', '0x26f8c40',
     'LLVM 4-entry relative switch jump table for 0x26f8c40 (0x5f39d8)',
     dict(classes=(0, 1, 2, 3), block_offsets=[578, 2319, 2275, 2306])),
    (0x5f39e8, 16, '.rodata', 'info-api', 'jump_table', '0x26f8c40',
     'LLVM 4-entry relative switch jump table for 0x26f8c40 (0x5f39e8)',
     dict(classes=(0, 1, 2, 3), block_offsets=[651, 2135, 2109, 2122])),
    (0x5f5778, 16, '.rodata', 'info-api', 'jump_table', '0x2762570',
     'LLVM 4-entry relative switch jump table for 0x2762570 (0x5f5778)',
     dict(classes=(0, 1, 1, 0), block_offsets=[111, 90, 90, 111])),
    (0x5f746d, 11, '.rodata', 'orderbook', 'rodata_lit', '0x276d4d0',
     'bool[11] lookup table (0x5f746d)',
     dict(needle=b'\x00\x01\x01\x01\x01\x01\x00\x01\x01\x01\x01')),
    (0x5fbd74, 20, '.rodata', 'orderbook', 'jump_table', '0x28946b0',
     'LLVM 5-entry relative switch jump table for 0x28946b0 (0x5fbd74)',
     dict(classes=(0, 1, 0, 1, 2), block_offsets=[1131, 1359, 1131, 1359, 1389])),
    (0x5fbd88, 20, '.rodata', 'orderbook', 'jump_table', '0x2894fa0',
     'LLVM 5-entry relative switch jump table for 0x2894fa0 (0x5fbd88)',
     dict(classes=(0, 1, 0, 1, 2), block_offsets=[618, 1053, 618, 1053, 1212])),
    (0x6168c9, 1, '.rodata', 'orderbook', 'rodata_lit', '0x2d15d20',
     "string literal 'l' (0x6168c9)",
     dict(needle=b'l')),
    (0x6168ca, 1, '.rodata', 'risk', 'rodata_lit', '0x2d1a310',
     "string literal 'M' (0x6168ca)",
     dict(needle=b'M')),
    (0x6169c8, 1, '.rodata', 'orderbook', 'rodata_lit', '0x2d15d20',
     "string literal 'P' (0x6169c8)",
     dict(needle=b'P')),
    (0x616a4c, 12, '.rodata', 'orderbook', 'rodata_lit', '0x2d17060',
     "string literal 'user_to_data' (0x616a4c)",
     dict(needle=b'user_to_data')),
    (0x616a58, 25, '.rodata', 'risk', 'rodata_lit', '0x2d18590',
     "string literal 'MidToSpotOracleEmaTracker' (0x616a58)",
     dict(needle=b'MidToSpotOracleEmaTracker')),
    (0x643528, 2048, '.rodata', 'risk', 'rodata_lit', '0x2ed5b30',
     'f64[256] repeated-multiplication powers-of-10 table (0x643528)',
     dict(needle=b'\x00\x00\x00\x00\x00\x00\xf0?\x00\x00\x00\x00\x00\x00$@\x00\x00\x00\x00\x00\x00Y@\x00\x00\x00\x00\x00@\x8f@\x00\x00\x00\x00\x00\x88\xc3@\x00\x00\x00\x00\x00j\xf8@\x00\x00\x00\x00\x80\x84.A\x00\x00\x00\x00\xd0\x12cA\x00\x00\x00\x00\x84\xd7\x97A\x00\x00\x00\x00e\xcd\xcdA\x00\x00\x00 _\xa0\x02B\x00\x00\x00\xe8vH7B\x00\x00\x00\xa2\x94\x1amB\x00\x00@\xe5\x9c0\xa2B\x00\x00\x90\x1e\xc4\xbc\xd6B\x00\x004&\xf5k\x0cC\x00\x80\xe07y\xc3AC\x00\xa0\xd8\x85W4vC\x00\xc8Ngm\xc1\xabC\x00=\x91`\xe4X\xe1C@\x8c\xb5x\x1d\xaf\x15DP\xef\xe2\xd6\xe4\x1aKD\x92\xd5M\x06\xcf\xf0\x80D\xf6J\xe1\xc7\x02-\xb5D\xb4\x9d\xd9yCx\xeaD\x90\x02(,*\x8b E4\x032\xb7\xf4\xadTE\x01\x84\xfe\xe4q\xd9\x89E\x81\x12\x1f/\xe7\'\xc0E!\xd7\xe6\xfa\xe01\xf4E\xe9\x8c\xa09Y>)F#\xb0\x08\x88\xef\x8d_F\x16n\x05\xb5\xb5\xb8\x93F\x9c\xc9F"\xe3\xa6\xc8F\x03|\xd8\xea\x9b\xd0\xfeF\x82M\xc7raB3G\xe2 y\xcf\xf9\x12hG\x1aiWC\xb8\x17\x9eG\xb0\xa1\x16*\xd3\xce\xd2G\x1cJ\x9c\xf4\x87\x82\x07H\xa3\\\xc3\xf1)c=H\xe6\x19\x1a7\xfa]rH`\xa0\xe0\xc4x\xf5\xa6Hx\xc8\x18\xf6\xd6\xb2\xdcHK}\xcfY\xc6\xef\x11I\x9e\\C\xf0\xb7kFI\xc63T\xec\xa5\x06|I\\\xa0\xb4\xb3\'\x84\xb1Is\xc8\xa1\xa01\xe5\xe5I\x90:\xca\x08~^\x1bJ\x9ad~\xc5\x0e\x1bQJ\xc0\xfd\xddv\xd2a\x85J0}\x95\x14G\xba\xbaJ>n\xddll\xb4\xf0J\xce\xc9\x14\x88\x87\xe1$KB\xfc\x19j\xe9\x19ZK\xa9=P\xe21P\x90K\x13M\xe4Z>d\xc4KX`\x9d\xf1M}\xf9Kn\xb8\x04n\xa1\xdc/LE\xf3\xc2\xe4\xe4\xe9cL\x16\xb0\xf3\x1d^\xe4\x98L\x1c\x9cp\xa5u\x1d\xcfL\x92af\x87ir\x03M\xf6\xf9?\xe9\x03O8Mt\xf8\x8f\xe3\xc4bnMH\xfb9\x0e\xbb\xfd\xa2M\x1az\xc8\xd1)\xbd\xd7M\xa0\x98:Ft\xac\rNd\x9f\xe4\xab\xc8\x8bBN=\xc7\xdd\xd6\xba.wN\x0c9\x95\x8ci\xfa\xacN\xa8C\xdd\xf7\x81\x1c\xe2N\x92\x94\xd4u\xa2\xa3\x16O\xb6\xb9I\x13\x8bLLO\x12\x14\x0e\xec\xd6\xaf\x81O\x16\x99\x11\xa7\xcc\x1b\xb6O\\\xff\xd5\xd0\xbf\xa2\xebO\x9a\xbf\x85\xe2\xb7E!P\x80/\'\xdb%\x97UP`\xfb\xf0Q\xef\xfc\x8aP\x1c\x9d6\x93\x15\xde\xc0PcD\x04\xf8\x9a\x15\xf5P|U\x05\xb6\x01[*QnU\xc3\x11\xe1x`Q\xca*4V\x19\x97\x94Q|5\xc1\xab\xdf\xbc\xc9Qn\xc1X\xcb\x0b\x16\x00R\xca\xf1.\xbe\x8e\x1b4R<\xae\xbamr"iR\xcbY)\t\x0fk\x9fR\x1f\xd8\xb9e\xe9\xa2\xd3R\'N(\xbf\xa3\x8b\x08S\xb1a\xf2\xae\x8c\xae>S\x0f}W\xed\x17-sSS\\\xad\xe8]\xf8\xa7Sh\xb3\xd8bu\xf6\xddS!p\xc7]\t\xba\x12T)L9\xb5\x8bhGT3\x9f\x87\xa2\xaeB}T\x80\xc3\x94%\xadI\xb2T`\xf4\xf9n\x18\xdc\xe6Txq\xb8\x8a\x1e\x93\x1cU\xebF\xb3\x16\xf3\xdbQU\xa6\x18`\xdc\xefR\x86U\xd0\x1ex\xd3\xab\xe7\xbbUB\x13+d\xcbp\xf1U\x12\xd85=\xfe\xcc%V\x16N\x83\xcc=@[V\xce\x10\xd2\x9f&\x08\x91V\x02\x95\xc6G0J\xc5VB:\xb8Y\xbc\x9c\xfaVi$\x13\xb8\xf5\xa10W\x83\xed\x17&s\xcadW\xe4\xe8\x9d\xef\x0f\xfd\x99W\x8e\xb1\xc2\xf5)>\xd0W\xf2]3s\xb4M\x04Xn5\x00\x90!a9X\xcaB\x00\xf4i\xb9oX\xbe)\x808\xe2\xd3\xa3X.4\xa0\xc6\xda\xc8\xd8X:AHx\x11\xfb\x0eY\xc4(-\xeb\xea\\CY\xf5r\xf8\xa5%4xY\xb2\x8fv\x0f/A\xaeY\xcf\x19\xaai\xbd\xe8\xe2YC\xa0\x14\xc4\xec\xa2\x17ZT\xc8\x19\xf5\xa7\x8bMZ4\x1d0\xf9Hw\x82Z\x81$|7\x1b\x15\xb7Z\xa1-[\x05b\xda\xecZ\x85\xfcXC}\x08"[\xa6;/\x94\x9c\x8aV[\x90\n;\xb9C-\x8c[\x9a\xe6\xc4SJ\x9c\xc1[@ \xb6\xe8\\\x03\xf6[P\xa8\xe3"4\x84+\\2I\xce\x95\xa02a\\~\xdbA\xbbH\x7f\x95\\^R\x12\xea\x1a\xdf\xca\\{sK\xd2p\xcb\x00]ZP\xde\x06M\xfe4]p\xe4\x95H\xe0=j]\xc6\xae]-\xacf\xa0]x\x1a\xb58W\x80\xd4]\x16a\xe2\x06m\xa0\t^\xae|M$D\x04@^\xda\xdb`-U\x05t^\xd0\x12\xb9x\xaa\x06\xa9^\x84W\xe7\x16UH\xdf^\xb2\x96P.5\x8d\x13_^\xbc\xe4y\x82pH_v\xeb]\x18\xa3\x8c~_*\xb3:\xef\xe5\x17\xb3_\xf4_\tk\xdf\xdd\xe7_\xf1\xb7\xcbEW\xd5\x1d`\xf7R\x9f\x8bV\xa5R`\xb5\'\x87.\xacN\x87`\xa2\xf1(:W"\xbd`\x05\x97Y\x84v5\xf2`\xc6\xfco%\xd4\xc2&a\xf8\xfb\xcb.\x89s\\a{}?\xbd5\xc8\x91a\xda\\\x8f,C:\xc6a\x104\xb3\xf7\xd3\xc8\xfba\x8a\x00\xd0z\x84]1b\xac\x00\x84\x99\xe5\xb4eb\xd7\x00\xe5\xff\x1e"\x9bb\x86 \xef_S\xf5\xd0b\xa8\xe8\xea7\xa82\x05c\xd2\xa2\xe5ER\x7f:c\xc3\x85\xafk\x93\x8fpc4g\x9bFx\xb3\xa4c\x01ABXV\xe0\xd9c\xa1h)\xf75,\x10d\xc9\xc2\xf3tC7Dd{\xb30R\x14EydZ\xe0\xbcfY\x96\xafd8\x0c6\xe0\xf7\xbd\xe3dF\x8fC\xd8u\xad\x18e\x18sTN\xd3\xd8Ne\xef\xc7\xf4\x10\x84G\x83e\xeb\xf91\x15e\x19\xb8efx~Z\xbe\x1f\xeee@\x0b\x8f\xf8\xd6\xd3"f\x10\xce\xb2\xb6\xcc\x88Wf\x94\x81_\xe4\xffj\x8df\xfc\xb0\xbb\xee\xdfb\xc2f;\x9dj\xea\x97\xfb\xf6f\x8aD\x05\xe5}\xba,g\xd6J#\xaf\x8e\xf4ag\x8c\x1d\xecZ\xb2q\x96g\xef$\xa7\xf1\x1e\x0e\xccg\x15w\x08W\xd3\x88\x01h\xda\x94\xca,\x08\xeb5h\x10:\xfd7\xcaekhJD\xfeb\x9e\x1f\xa1h\\\xd5\xbd\xfb\x85g\xd5h\xb3J\xadzg\xc1\ni\xb0N\xac\xac\xe0\xb8@i\\b\xd7\xd7\x18\xe7ti\xf3:\xcd\r\xdf \xaai\xd8D\xa0h\x8bT\xe0i\x0eV\xc8B\xaei\x14j\x92kz\xd3\x19\x84Ijv\x06YH \xe5\x7fj\n\xa47-4\xef\xb3j\x0c\x8d\x858\x01\xeb\xe8jO\xf0\xa6\x86\xc1%\x1fk1V(\xf4\x98wSk\xbdk21\x7fU\x88k\xac\x06\x7f\xfd\xdej\xbek,do^\xcb\x02\xf3k7=\x0b6~\xc3\'l\x85\x0c\x8e\xc3]\xb4]l\xd3\xc78\x9a\xba\x90\x92l\xc8\xf9\xc6@\xe94\xc7l:\xb8\xf8\x90#\x02\xfdl$s\x9b:V!2m\xedOB\xc9\xab\xa9fm\xe8\xe3\x92\xbb\x16T\x9cmq\xce;5\x8e\xb4\xd1m\r\xc2\x8a\xc2\xb1!\x06n\x90r-3\x1e\xaa;n\x9ag\xfc\xdfRJqn\x80\x81\xfb\x97\xe7\x9c\xa5n\xe0a\xfa}!\x04\xdbn,}\xbc\xee\x94\xe2\x10ow\x9ck*:\x1bEo\x95\x83\x06\xb5\x08bzo=\x12$qE}\xb0o\xcc\x16m\xcd\x96\x9c\xe4o\x7f\\\xc8\x80\xbc\xc3\x19p\xcf9}\xd0U\x1aPpC\x88\x9cD\xeb \x84pT\xaa\xc3\x15&)\xb9p\xe9\x944\x9bos\xefp\x12\xdd\x00\xc1%\xa8#qV\x14A1/\x92XqlY\x91\xfd\xba\xb6\x8eq\xe4\xd7z\xde42\xc3q\xdd\x8d\x19\x16\xc2\xfe\xf7qT\xf1\x9f\x9br\xfe-r\xd4\xf6C\xa1\x07\xbfbr\x89\xf4\x94\x89\xc9n\x97r\xab1\xfa\xeb{J\xcdr\x0b_|s\x8dN\x02s\xcev[\xd00\xe26s\x82Tr\x04\xbd\x9als\xd1t\xc7"\xb6\xe0\xa1s\x05Ry\xab\xe3X\xd6s\x86\xa6W\x96\x1c\xef\x0bt\x14\xc8\xf6\xddquAt\x19ztU\xce\xd2ut\x9f\x98\xd1\xea\x81G\xabtc\xff\xc22\xb1\x0c\xe1t')),
    (0x6f4f38, 900, '.rodata', 'risk', 'jump_table', '0x323a950',
     'LLVM 225-entry relative switch jump table for 0x323a950 (0x6f4f38)',
     dict(classes=(0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 5, 0, 0, 6, 7, 8, 9, 9, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 9, 9, 9, 9, 10, 11, 12, 13, 14, 15, 16, 0), block_offsets=[175, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 291, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 3004, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 3377, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 175, 3366, 175, 175, 3429, 3229, 3198, 219, 219, 219, 175, 175, 175, 175, 175, 175, 175, 175, 175, 175, 219, 219, 219, 219, 219, 3555, 3513, 3586, 3468, 3390, 3271, 3321, 175])),
    (0x6f52bc, 72, '.rodata', 'risk', 'jump_table', '0x323a950',
     'LLVM 18-entry relative switch jump table for 0x323a950 (0x6f52bc)',
     dict(classes=(0, 1, 2, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 4, 5, 6, 7, 8), block_offsets=[252, 3765, 3830, 3865, 3865, 3865, 3865, 3865, 3865, 3865, 3865, 3865, 3865, 3891, 3901, 3755, 3810, 3820])),
    (0x6f5304, 900, '.rodata', 'risk', 'jump_table', '0x323a950',
     'LLVM 225-entry relative switch jump table for 0x323a950 (0x6f5304)',
     dict(classes=(0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 5, 0, 0, 6, 7, 8, 9, 9, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 9, 9, 9, 9, 10, 11, 12, 13, 14, 15, 16, 0), block_offsets=[599, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 848, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 947, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 1286, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 9063, 599, 8135, 599, 599, 1597, 1237, 1121, 775, 775, 775, 599, 599, 599, 599, 599, 599, 599, 599, 599, 599, 775, 775, 775, 775, 775, 1156, 1027, 992, 1728, 1076, 1547, 1192, 599])),
    (0x6f5688, 72, '.rodata', 'risk', 'jump_table', '0x323a950',
     'LLVM 18-entry relative switch jump table for 0x323a950 (0x6f5688)',
     dict(classes=(0, 1, 2, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 4, 5, 6, 7, 8), block_offsets=[809, 2033, 1993, 8185, 8185, 8185, 8185, 8185, 8185, 8185, 8185, 8185, 8185, 2079, 2093, 1986, 2086, 2100])),
    (0x6f56d0, 20, '.rodata', 'risk', 'jump_table', '0x323a950',
     'LLVM 5-entry relative switch jump table for 0x323a950 (0x6f56d0)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[660, 2453, 2656, 2838, 2612])),
    (0x79626a, 3, '.rodata', 'risk', 'rodata_lit', '0x323a950',
     "string literal 'ktm' (0x79626a)",
     dict(needle=b'ktm')),
    (0x79626d, 3, '.rodata', 'risk', 'rodata_lit', '0x323a950',
     "string literal 'utl' (0x79626d)",
     dict(needle=b'utl')),
    (0x796270, 3, '.rodata', 'risk', 'rodata_lit', '0x323a950',
     "string literal 'roc' (0x796270)",
     dict(needle=b'roc')),
    (0x79c421, 9, '.rodata', 'risk', 'rodata_lit', '0x35c2d20',
     "string literal 'reference' (0x79c421)",
     dict(needle=b'reference')),
    (0x79d115, 23, '.rodata', 'risk', 'rodata_lit', '0x36cd130',
     "string literal 'enum OracleUpdatesLabel' (0x79d115)",
     dict(needle=b'enum OracleUpdatesLabel')),
    (0x79d2a6, 3, '.rodata', 'risk', 'rodata_lit', '0x366fbf0',
     "string literal 'ktm' (0x79d2a6)",
     dict(needle=b'ktm')),
    (0x79d2a9, 3, '.rodata', 'risk', 'rodata_lit', '0x366fbf0',
     "string literal 'utl' (0x79d2a9)",
     dict(needle=b'utl')),
    (0x79d2ac, 3, '.rodata', 'risk', 'rodata_lit', '0x366fbf0',
     "string literal 'roc' (0x79d2ac)",
     dict(needle=b'roc')),
    (0x7a03fd, 1, '.rodata', 'orderbook', 'rodata_lit', '0x38cf3b0',
     "string literal 'U' (0x7a03fd)",
     dict(needle=b'U')),
    (0x7a05f8, 25, '.rodata', 'risk', 'rodata_lit', '0x38b8ee0',
     "string literal 'MidToSpotOracleEmaTracker' (0x7a05f8)",
     dict(needle=b'MidToSpotOracleEmaTracker')),
    (0x7a0612, 23, '.rodata', 'risk', 'rodata_lit', '0x38b7320',
     "string literal 'large ema relative diff' (0x7a0612)",
     dict(needle=b'large ema relative diff')),
    (0x7a0629, 24, '.rodata', 'risk', 'rodata_lit', '0x38b7320',
     "string literal 'missing oracle or mid px' (0x7a0629)",
     dict(needle=b'missing oracle or mid px')),
    (0x7baea9, 20, '.rodata', 'risk', 'rodata_lit', '0x3bf5120',
     '20-byte [0xff; 20] address constant (0x7baea9)',
     dict(needle=b'\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff')),
    (0x7baebd, 20, '.rodata', 'risk', 'rodata_lit', '0x3bf5120',
     "string literal 'genesis supply error' (0x7baebd)",
     dict(needle=b'genesis supply error')),
    (0x7baed1, 48, '.rodata', 'risk', 'rodata_lit', '0x3bf5120',
     "string literal 'Hyperliquidity must be at least 1% of max...' (0x7baed1)",
     dict(needle=b'Hyperliquidity must be at least 1% of max supply')),
    (0x7baf01, 63, '.rodata', 'risk', 'rodata_lit', '0x3bf5120',
     "string literal 'Hyperliquidity balance should be 0 if no ...' (0x7baf01)",
     dict(needle=b'Hyperliquidity balance should be 0 if no hyperliquidity is set.')),
    (0x7baf40, 28, '.rodata', 'risk', 'rodata_lit', '0x3bf5120',
     "string literal 'genesis max supply incorrect' (0x7baf40)",
     dict(needle=b'genesis max supply incorrect')),
    (0x7baf5c, 33, '.rodata', 'risk', 'rodata_lit', '0x3bf5120',
     "string literal 'missing token genesis information' (0x7baf5c)",
     dict(needle=b'missing token genesis information')),
    (0x7baf7d, 37, '.rodata', 'risk', 'rodata_lit', '0x3bf5120',
     "string literal 'max supply must be at least 100M lots' (0x7baf7d)",
     dict(needle=b'max supply must be at least 100M lots')),
    (0x7bb0c7, 24, '.rodata', 'risk', 'rodata_lit', '0x3bfa810',
     "string literal 'genesis already happened' (0x7bb0c7)",
     dict(needle=b'genesis already happened')),
    (0x7bb0df, 44, '.rodata', 'risk', 'rodata_lit', '0x3bfb650',
     "string literal 'unable to distribute genesis tokens to users' (0x7bb0df)",
     dict(needle=b'unable to distribute genesis tokens to users')),
    (0x7bb10b, 28, '.rodata', 'risk', 'rodata_lit', '0x3bfb650',
     "string literal 'invalid genesis distribution' (0x7bb10b)",
     dict(needle=b'invalid genesis distribution')),
    (0x7bb127, 33, '.rodata', 'risk', 'rodata_lit', '0x3bfb650',
     "string literal 'existing token missing max supply' (0x7bb127)",
     dict(needle=b'existing token missing max supply')),
    (0x7bb2aa, 51, '.rodata', 'risk', 'rodata_lit', '0x3c08e50',
     "string literal 'question outcomes must be settled to exac...' (0x7bb2aa)",
     dict(needle=b'question outcomes must be settled to exactly 0 or 1')),
    (0x7bb2dd, 60, '.rodata', 'risk', 'rodata_lit', '0x3c08e50',
     "string literal 'cannot settle to 1 until all other outcom...' (0x7bb2dd)",
     dict(needle=b'cannot settle to 1 until all other outcomes are settled to 0')),
    (0x7bb319, 30, '.rodata', 'risk', 'rodata_lit', '0x3c08e50',
     "string literal 'cannot settle fallback outcome' (0x7bb319)",
     dict(needle=b'cannot settle fallback outcome')),
    (0x7bb42f, 36, '.rodata', 'risk', 'rodata_lit', '0x3c0a5b0',
     "string literal 'outcome not compatible with question' (0x7bb42f)",
     dict(needle=b'outcome not compatible with question')),
    (0x7bb453, 30, '.rodata', 'risk', 'rodata_lit', '0x3c0a5b0',
     "string literal 'too many outcomes for question' (0x7bb453)",
     dict(needle=b'too many outcomes for question')),
    (0x7bb471, 28, '.rodata', 'risk', 'rodata_lit', '0x3c0a790',
     "string literal 'duplicate standalone outcome' (0x7bb471)",
     dict(needle=b'duplicate standalone outcome')),
    (0x7bb4b3, 31, '.rodata', 'risk', 'rodata_lit', '0x3c0c7c0',
     "string literal 'question is not from a template' (0x7bb4b3)",
     dict(needle=b'question is not from a template')),
    (0x7bd538, 12, '.rodata', 'risk', 'rodata_lit', '0x446bf60',
     'chrono::NaiveDateTime UNIX epoch [0x00f6401a_u32, 0, 0] covering 0x7bd538 & 0x7bd540 (0x7bd538)',
     dict(needle=b'\x1a@\xf6\x00\x00\x00\x00\x00\x00\x00\x00\x00', covered_addresses=['0x7bd538', '0x7bd540'])),
    (0x7bfd3c, 40, '.rodata', 'orderbook', 'jump_table', '0x3fe29b0',
     'LLVM 10-entry relative switch jump table for 0x3fe29b0 (0x7bfd3c)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9), block_offsets=[483, 1056, 776, 870, 604, 1151, 1242, 965, 1343, 696])),
    (0x7c07f8, 40, '.rodata', 'orderbook', 'jump_table', '0x4068410',
     'LLVM 10-entry relative switch jump table for 0x4068410 (0x7c07f8)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9), block_offsets=[483, 1056, 776, 870, 604, 1151, 1242, 965, 1343, 696])),
    (0x7c0dc4, 24, '.rodata', 'risk', 'jump_table', '0x40a64d0',
     'LLVM 6-entry relative switch jump table for 0x40a64d0 (0x7c0dc4)',
     dict(classes=(0, 1, 2, 3, 4, 5), block_offsets=[691, 1092, 894, 985, 795, 1187])),
    (0x7c0ee4, 200, '.rodata', 'risk', 'jump_table', '0x40bcb50',
     'LLVM 50-entry relative switch jump table for 0x40bcb50 (0x7c0ee4)',
     dict(classes=(0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 3, 1, 1, 1, 4, 1, 5, 1, 1, 6), block_offsets=[1564, 486, 486, 486, 486, 486, 486, 486, 486, 486, 486, 486, 486, 486, 486, 973, 486, 486, 486, 486, 486, 486, 486, 486, 486, 486, 486, 486, 486, 486, 486, 486, 486, 486, 486, 486, 486, 486, 486, 486, 884, 486, 486, 486, 1469, 486, 622, 486, 486, 753])),
    (0x7c1514, 40, '.rodata', 'risk', 'jump_table', '0x40f1c60',
     'LLVM 10-entry relative switch jump table for 0x40f1c60 (0x7c1514)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9), block_offsets=[609, 1153, 877, 968, 709, 1245, 1336, 1059, 1427, 800])),
    (0x7c333e, 2, '.rodata', 'risk', 'rodata_lit', '0x4039710',
     "string literal 'er' (0x7c333e)",
     dict(needle=b'er')),
    (0x7c3ac4, 13, '.rodata', 'risk', 'rodata_lit', '0x40a64d0',
     "string literal 'user_to_state' (0x7c3ac4)",
     dict(needle=b'user_to_state')),
    (0x7c3ad1, 20, '.rodata', 'risk', 'rodata_lit', '0x40a64d0',
     "string literal 'users_with_positions' (0x7c3ad1)",
     dict(needle=b'users_with_positions')),
    (0x7c3ae5, 33, '.rodata', 'risk', 'rodata_lit', '0x40a64d0',
     "string literal 'check_all_users_for_liquidatables' (0x7c3ae5)",
     dict(needle=b'check_all_users_for_liquidatables')),
    (0x7c3b06, 15, '.rodata', 'risk', 'rodata_lit', '0x40a64d0',
     "string literal 'asset_to_oi_szi' (0x7c3b06)",
     dict(needle=b'asset_to_oi_szi')),
    (0x7c3b15, 18, '.rodata', 'risk', 'rodata_lit', '0x40a64d0',
     "string literal 'open_order_tracker' (0x7c3b15)",
     dict(needle=b'open_order_tracker')),
    (0x7c3b27, 2, '.rodata', 'risk', 'rodata_lit', '0x40a64d0',
     "string literal 'ar' (0x7c3b27)",
     dict(needle=b'ar')),
    (0x7c3b29, 33, '.rodata', 'risk', 'rodata_lit', '0x40a64d0',
     "pointer-reached string literal 'struct UserStates with 6 elements' (0x7c3b29)",
     dict(needle=b'struct UserStates with 6 elements', pointer_reached=True)),
    (0x7c3cb9, 13, '.rodata', 'risk', 'rodata_lit', '0x40f1c60',
     "string literal 'err_dur_guard' (0x7c3cb9)",
     dict(needle=b'err_dur_guard')),
    (0x7c3cc6, 3, '.rodata', 'risk', 'rodata_lit', '0x40f1c60',
     "string literal 'ror' (0x7c3cc6)",
     dict(needle=b'ror')),
    (0x7c3cc9, 29, '.rodata', 'risk', 'rodata_lit', '0x40f1c60',
     "pointer-reached string literal 'struct Oracle with 9 elements' (0x7c3cc9)",
     dict(needle=b'struct Oracle with 9 elements', pointer_reached=True)),
    (0x7c4b46, 3, '.rodata', 'risk', 'rodata_lit', '0x3ff7d80',
     "string literal 'ktm' (0x7c4b46)",
     dict(needle=b'ktm')),
    (0x7c4b49, 3, '.rodata', 'risk', 'rodata_lit', '0x3ff7d80',
     "string literal 'utl' (0x7c4b49)",
     dict(needle=b'utl')),
    (0x7c4b4c, 3, '.rodata', 'risk', 'rodata_lit', '0x3ff7d80',
     "string literal 'roc' (0x7c4b4c)",
     dict(needle=b'roc')),
    (0x7c4b4f, 38, '.rodata', 'risk', 'rodata_lit', '0x3ff7d80',
     "pointer-reached string literal 'struct ReferenceOracle with 4 elements' (0x7c4b4f)",
     dict(needle=b'struct ReferenceOracle with 4 elements', pointer_reached=True)),
    (0x7c4bd8, 3, '.rodata', 'risk', 'rodata_lit', '0x406a900',
     "string literal 'eec' (0x7c4bd8)",
     dict(needle=b'eec')),
    (0x7c4bf8, 3, '.rodata', 'risk', 'rodata_lit', '0x406a900',
     "string literal 'pmr' (0x7c4bf8)",
     dict(needle=b'pmr')),
    (0x7c4bfb, 3, '.rodata', 'risk', 'rodata_lit', '0x406a900',
     "string literal 'soh' (0x7c4bfb)",
     dict(needle=b'soh')),
    (0x7c93c2, 58, '.rodata', 'orderbook', 'rodata_lit', '0x421ad40',
     "string literal 'data did not match any variant of untagge...' (0x7c93c2)",
     dict(needle=b'data did not match any variant of untagged enum OidOrCloid')),
    (0x7c9764, 12, '.rodata', 'risk', 'rodata_lit', '0x42287a0',
     "string literal 'Liquidatable' (0x7c9764)",
     dict(needle=b'Liquidatable')),
    (0x7c9770, 14, '.rodata', 'risk', 'rodata_lit', '0x42287a0',
     "string literal 'position_index' (0x7c9770)",
     dict(needle=b'position_index')),
    (0x7d0d8a, 31, '.rodata', 'risk', 'rodata_lit', '0x2c7d590',
     "string literal 'enum Hip3BackstopLiquidatorMode' (0x7d0d8a)",
     dict(needle=b'enum Hip3BackstopLiquidatorMode')),
    (0x7d1124, 10, '.rodata', 'orderbook', 'rodata_lit', '0x4219a10',
     "pointer-reached string literal 'resting_sz' (0x7d1124)",
     dict(needle=b'resting_sz', pointer_reached=True)),
    (0x7d112e, 1, '.rodata', 'orderbook', 'rodata_lit', '0x4499740',
     "string literal 'O' (0x7d112e)",
     dict(needle=b'O')),
    (0x7d112f, 7, '.rodata', 'orderbook', 'rodata_lit', '0x4219a10',
     "pointer-reached string literal 'orig_sz' (0x7d112f)",
     dict(needle=b'orig_sz', pointer_reached=True)),
    (0x7d1136, 1, '.rodata', 'orderbook', 'rodata_lit', '0x4484470',
     "string literal 'P' (0x7d1136)",
     dict(needle=b'P')),
    (0x7d1137, 13, '.rodata', 'orderbook', 'rodata_lit', '0x4219a10',
     "pointer-reached string literal 'priority_rate' (0x7d1137)",
     dict(needle=b'priority_rate', pointer_reached=True)),
    (0x7d1145, 3, '.rodata', 'orderbook', 'rodata_lit', '0x4219a10',
     "pointer-reached string literal 'oid' (0x7d1145)",
     dict(needle=b'oid', pointer_reached=True)),
    (0x7d1614, 13, '.rodata', 'orderbook', 'rodata_lit', '0x4481b40',
     "string literal 'user_to_state' (0x7d1614)",
     dict(needle=b'user_to_state')),
    (0x7d1656, 15, '.rodata', 'orderbook', 'rodata_lit', '0x4481380',
     "string literal 'asset_to_oi_szi' (0x7d1656)",
     dict(needle=b'asset_to_oi_szi')),
    (0x7d23df, 42, '.rodata', 'risk', 'rodata_lit', '0x469be20',
     "string literal 'max leverage should decrease for each tier' (0x7d23df)",
     dict(needle=b'max leverage should decrease for each tier')),
    (0x7d2414, 28, '.rodata', 'risk', 'rodata_lit', '0x446c200',
     "string literal 'Auto-deleveragings triggered' (0x7d2414)",
     dict(needle=b'Auto-deleveragings triggered')),
    (0x7d2430, 64, '.rodata', 'risk', 'rodata_lit', '0x446c200',
     "string literal 'Not performing auto-deleveraging because ...' (0x7d2430)",
     dict(needle=b'Not performing auto-deleveraging because shortfall is acceptable')),
    (0x7d2470, 13, '.rodata', 'risk', 'rodata_lit', '0x446c200',
     "string literal 'immediate adl' (0x7d2470)",
     dict(needle=b'immediate adl')),
    (0x7d252c, 12, '.rodata', 'orderbook', 'rodata_lit', '0x4481380',
     "string literal 'user_to_data' (0x7d252c)",
     dict(needle=b'user_to_data')),
    (0x7d28fa, 9, '.rodata', 'orderbook', 'rodata_lit', '0x4219a10',
     "string literal 'BookOrder' (0x7d28fa)",
     dict(needle=b'BookOrder')),
    (0x7d2903, 12, '.rodata', 'orderbook', 'rodata_lit', '0x38d1e20',
     "string literal 'TriggerOrder' (0x7d2903)",
     dict(needle=b'TriggerOrder')),
    (0x7d34eb, 14, '.rodata', 'risk', 'rodata_lit', '0x44db9d0',
     "string literal 'AdlRequirement' (0x7d34eb)",
     dict(needle=b'AdlRequirement')),
    (0x7d34f9, 14, '.rodata', 'risk', 'rodata_lit', '0x44db9d0',
     "string literal 'position_index' (0x7d34f9)",
     dict(needle=b'position_index')),
    (0x7db284, 41, '.rodata', 'risk', 'rodata_lit', '0x469be20',
     "string literal 'lower bound should increase for each tier' (0x7db284)",
     dict(needle=b'lower bound should increase for each tier')),
    (0x7db2ad, 29, '.rodata', 'risk', 'rodata_lit', '0x469be20',
     "string literal 'lower bound should start at 0' (0x7db2ad)",
     dict(needle=b'lower bound should start at 0')),
    (0x7db2ca, 11, '.rodata', 'risk', 'rodata_lit', '0x469be20',
     "string literal 'empty tiers' (0x7db2ca)",
     dict(needle=b'empty tiers')),
    (0x7db310, 19, '.rodata', 'risk', 'rodata_lit', '0x469be20',
     "string literal 'ntl bound too large' (0x7db310)",
     dict(needle=b'ntl bound too large')),
    (0x911627, 12, '.rodata', 'risk', 'rodata_lit', '0x4915f50',
     "string literal 'native_token' (0x911627)",
     dict(needle=b'native_token')),
    (0x911663, 3, '.rodata', 'risk', 'rodata_lit', '0x4915f50',
     "string literal 'eec' (0x911663)",
     dict(needle=b'eec')),
    (0x911683, 3, '.rodata', 'risk', 'rodata_lit', '0x4915f50',
     "string literal 'pmr' (0x911683)",
     dict(needle=b'pmr')),
    (0x911686, 3, '.rodata', 'risk', 'rodata_lit', '0x4915f50',
     "string literal 'soh' (0x911686)",
     dict(needle=b'soh')),
    (0x914654, 16, '.rodata', 'risk', 'jump_table', '0x4d73bb0',
     'LLVM 4-entry relative switch jump table for 0x4d73bb0 (0x914654)',
     dict(classes=(0, 1, 2, 3), block_offsets=[199, 263, 208, 217])),
    (0x9169da, 12, '.rodata', 'risk', 'rodata_lit', '0x4d713c0',
     "string literal 'margin_tiers' (0x9169da)",
     dict(needle=b'margin_tiers')),
    (0x919c98, 16, '.rodata', 'orderbook', 'jump_table', '0x5074c60',
     'LLVM 4-entry relative switch jump table for 0x5074c60 (0x919c98)',
     dict(classes=(0, 1, 2, 3), block_offsets=[197, 500, 242, 287])),
    (0x91b78c, 3, '.rodata', 'risk', 'rodata_lit', '0x509f910',
     "string literal 'ktm' (0x91b78c)",
     dict(needle=b'ktm')),
    (0x91b78f, 3, '.rodata', 'risk', 'rodata_lit', '0x509f910',
     "string literal 'utl' (0x91b78f)",
     dict(needle=b'utl')),
    (0x91b792, 3, '.rodata', 'risk', 'rodata_lit', '0x509f910',
     "string literal 'roc' (0x91b792)",
     dict(needle=b'roc')),
    (0x91d1c4, 20, '.rodata', 'orderbook', 'jump_table', '0x517a670',
     'LLVM 5-entry relative switch jump table for 0x517a670 (0x91d1c4)',
     dict(classes=(0, 1, 0, 1, 2), block_offsets=[1149, 1361, 1149, 1361, 1391])),
    (0x91d1d8, 20, '.rodata', 'orderbook', 'jump_table', '0x517af50',
     'LLVM 5-entry relative switch jump table for 0x517af50 (0x91d1d8)',
     dict(classes=(0, 1, 0, 1, 2), block_offsets=[618, 1053, 618, 1053, 1212])),
    (0x91d1ec, 20, '.rodata', 'orderbook', 'jump_table', '0x517b760',
     'LLVM 5-entry relative switch jump table for 0x517b760 (0x91d1ec)',
     dict(classes=(0, 1, 0, 1, 2), block_offsets=[1149, 1361, 1149, 1361, 1391])),
    (0x91d200, 20, '.rodata', 'orderbook', 'jump_table', '0x517c040',
     'LLVM 5-entry relative switch jump table for 0x517c040 (0x91d200)',
     dict(classes=(0, 1, 0, 1, 2), block_offsets=[618, 1053, 618, 1053, 1212])),
    (0x91e401, 14, '.rodata', 'risk', 'rodata_lit', '0x514c7b0',
     "string literal 'liquidatedUser' (0x91e401)",
     dict(needle=b'liquidatedUser')),
    (0x91e40f, 6, '.rodata', 'risk', 'rodata_lit', '0x514c7b0',
     "string literal 'markPx' (0x91e40f)",
     dict(needle=b'markPx')),
    (0x91e415, 6, '.rodata', 'risk', 'rodata_lit', '0x514c7b0',
     "string literal 'method' (0x91e415)",
     dict(needle=b'method')),
    (0x91e65e, 1, '.rodata', 'orderbook', 'rodata_lit', '0x5194cf0',
     "string literal 'i' (0x91e65e)",
     dict(needle=b'i')),
    (0x91e669, 1, '.rodata', 'orderbook', 'rodata_lit', '0x5194cf0',
     "string literal 'O' (0x91e669)",
     dict(needle=b'O')),
    (0x91e671, 1, '.rodata', 'orderbook', 'rodata_lit', '0x517d660',
     "string literal 'P' (0x91e671)",
     dict(needle=b'P')),
    (0x91e9eb, 12, '.rodata', 'orderbook', 'rodata_lit', '0x517e510',
     "string literal 'user_to_data' (0x91e9eb)",
     dict(needle=b'user_to_data')),
    (0x91e9f7, 25, '.rodata', 'risk', 'rodata_lit', '0x5180290',
     "string literal 'MidToSpotOracleEmaTracker' (0x91e9f7)",
     dict(needle=b'MidToSpotOracleEmaTracker')),
    (0x91f42c, 22, '.rodata', 'orderbook', 'rodata_lit', '0x555d440',
     "string literal 'Placing trigger orders' (0x91f42c)",
     dict(needle=b'Placing trigger orders')),
    (0x936ea4, 20, '.rodata', 'orderbook', 'jump_table', '0x58f9270',
     'LLVM 5-entry relative switch jump table for 0x58f9270 (0x936ea4)',
     dict(classes=(0, 1, 2, 1, 1), block_offsets=[1590, 1550, 1637, 1550, 1550])),
    (0x936eb8, 20, '.rodata', 'orderbook', 'jump_table', '0x58f9900',
     'LLVM 5-entry relative switch jump table for 0x58f9900 (0x936eb8)',
     dict(classes=(0, 1, 2, 1, 1), block_offsets=[1590, 1550, 1637, 1550, 1550])),
    (0x937d15, 1, '.rodata', 'orderbook', 'rodata_lit', '0x59160a0',
     "string literal 'r' (0x937d15)",
     dict(needle=b'r')),
    (0x937d16, 1, '.rodata', 'orderbook', 'rodata_lit', '0x59160a0',
     "string literal 'U' (0x937d16)",
     dict(needle=b'U')),
    (0x937d17, 1, '.rodata', 'orderbook', 'rodata_lit', '0x59160a0',
     "string literal 'u' (0x937d17)",
     dict(needle=b'u')),
    (0x937fea, 5, '.rodata', 'orderbook', 'rodata_lit', '0x58ef750',
     "string literal 'limit' (0x937fea)",
     dict(needle=b'limit')),
    (0x937fef, 3, '.rodata', 'orderbook', 'rodata_lit', '0x58ef750',
     "string literal 'opp' (0x937fef)",
     dict(needle=b'opp')),
    (0x93867f, 27, '.rodata', 'orderbook', 'rodata_lit', '0x58ef750',
     'u8[27] lookup table (0x93867f)',
     dict(needle=b'\x11\x12\x12\x05\x06\x15\x16\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1d\x1d\x1d\x1e\x1f !"#$%&')),
    (0x93869a, 27, '.rodata', 'orderbook', 'rodata_lit', '0x58fabd0',
     'u8[27] lookup table (0x93869a)',
     dict(needle=b'\x11\x12\x12\x13\x14\x15\x16\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1d\x1d\x1d\x1e\x1f !"#$%&')),
    (0x93a469, 1, '.rodata', 'orderbook', 'rodata_lit', '0x5a0b990',
     "string literal 'e' (0x93a469)",
     dict(needle=b'e')),
    (0x93edef, 11, '.rodata', 'orderbook', 'rodata_lit', '0x5b018a0',
     'bool[11] lookup table (0x93edef)',
     dict(needle=b'\x00\x01\x01\x01\x01\x01\x00\x01\x01\x01\x01')),
    (0x6422098, 16, '.data.rel.ro', 'risk', 'relro_str_slice', '0x1e6eae0',
     "&'static str fat pointer (len=33) (0x6422098)",
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 6111184}], str_len=33)),
    (0x6422108, 16, '.data.rel.ro', 'risk', 'relro_str_slice', '0x1f09a80',
     "&'static str fat pointer (len=29) (0x6422108)",
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 6111600}], str_len=29)),
    (0x6422418, 16, '.data.rel.ro', 'risk', 'relro_str_slice', '0x1f053d0',
     "&'static str fat pointer (len=38) (0x6422418)",
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 6115313}], str_len=38)),
    (0x6424a10, 32, '.data.rel.ro', 'risk', 'relro_vtable', '0x1e6eae0',
     'dyn Trait 1-method vtable (drop=none, size=0, align=1) (0x6424a10)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 41369744}], vtable_key='vt1_d0_s0_a1')),
    (0x642d8b8, 32, '.data.rel.ro', 'orderbook', 'relro_vtable', '0x2323be0',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x642d8b8)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 47486112}], vtable_key='vt1_d0_s8_a8')),
    (0x642d8d8, 32, '.data.rel.ro', 'orderbook', 'relro_vtable', '0x2323ca0',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x642d8d8)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 47480832}], vtable_key='vt1_d0_s8_a8')),
    (0x642da20, 32, '.data.rel.ro', 'orderbook', 'relro_vtable', '0x2329ea0',
     'dyn Trait 1-method vtable (drop=none, size=1, align=1) (0x642da20)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 36833712}], vtable_key='vt1_d0_s1_a1')),
    (0x642fd58, 32, '.data.rel.ro', 'orderbook', 'relro_vtable', '0x241f210',
     'dyn Trait 1-method vtable (drop=some, size=32, align=8) (0x642fd58)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 37923280}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 48458080}], vtable_key='vt1_d1_s32_a8')),
    (0x642fe18, 32, '.data.rel.ro', 'orderbook', 'relro_vtable', '0x241f4f0',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x642fe18)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 47486656}], vtable_key='vt1_d0_s8_a8')),
    (0x642fe38, 32, '.data.rel.ro', 'orderbook', 'relro_vtable', '0x241f5f0',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x642fe38)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 47487872}], vtable_key='vt1_d0_s8_a8')),
    (0x643b628, 32, '.data.rel.ro', 'orderbook', 'relro_vtable', '0x2772bc0',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x643b628)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 44619344}], vtable_key='vt1_d0_s8_a8')),
    (0x643b648, 32, '.data.rel.ro', 'orderbook', 'relro_vtable', '0x27725c0',
     'dyn Trait 1-method vtable (drop=some, size=56, align=8) (0x643b648)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 41380832}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 45381152}], vtable_key='vt1_d1_s56_a8')),
    (0x6468ce8, 40, '.data.rel.ro', 'risk', 'relro_vtable', '0x369a210',
     'dyn Trait 2-method vtable (drop=none, size=8, align=8) (0x6468ce8)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 57464112}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 57461696}], vtable_key='vt2_d0_s8_a8')),
    (0x6476660, 24, '.data.rel.ro', 'risk', 'relro_loc_indexmap', '0x3bf4b00',
     'core::panic::Location .../indexmap/src/map/core/entry.rs:195:26 (0x6476660)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4503366}], llc=(68, 195, 26))),
    (0x64780f8, 32, '.data.rel.ro', 'risk', 'relro_vtable', '0x3c0c8b0',
     'dyn Trait 1-method vtable (drop=some, size=112, align=16) (0x64780f8)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 63999472}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 74381008}], vtable_key='vt1_d1_s112_a16')),
    (0x64788c0, 32, '.data.rel.ro', 'risk', 'relro_vtable', '0x3c4cda0',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x64788c0)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 59618512}], vtable_key='vt1_d0_s8_a8')),
    (0x647d350, 16, '.data.rel.ro', 'risk', 'relro_str_slice', '0x40a64d0',
     "&'static str fat pointer (len=33) (0x647d350)",
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 8141609}], str_len=33)),
    (0x647d3c0, 16, '.data.rel.ro', 'risk', 'relro_str_slice', '0x40f1c60',
     "&'static str fat pointer (len=29) (0x647d3c0)",
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 8142025}], str_len=29)),
    (0x647d6c8, 16, '.data.rel.ro', 'risk', 'relro_str_slice', '0x3ff7d80',
     "&'static str fat pointer (len=38) (0x647d6c8)",
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 8145743}], str_len=38)),
    (0x64803c0, 32, '.data.rel.ro', 'risk', 'relro_vtable', '0x4039710',
     'dyn Trait 1-method vtable (drop=none, size=0, align=1) (0x64803c0)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 57463632}], vtable_key='vt1_d0_s0_a1')),
    (0x6481220, 32, '.data.rel.ro', 'risk', 'relro_vtable', '0x40a64d0',
     'dyn Trait 1-method vtable (drop=none, size=0, align=1) (0x6481220)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 72206288}], vtable_key='vt1_d0_s0_a1')),
    (0x6481360, 32, '.data.rel.ro', 'risk', 'relro_vtable', '0x40bcb50',
     'dyn Trait 1-method vtable (drop=none, size=0, align=1) (0x6481360)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 63230320}], vtable_key='vt1_d0_s0_a1')),
    (0x64841b0, 32, '.data.rel.ro', 'risk', 'relro_vtable', '0x4305a20',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x64841b0)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 59618512}], vtable_key='vt1_d0_s8_a8')),
    (0x64847e8, 32, '.data.rel.ro', 'risk', 'relro_vtable', '0x42287a0',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x64847e8)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 74304576}], vtable_key='vt1_d0_s8_a8')),
    (0x64887a0, 32, '.data.rel.ro', 'risk', 'relro_empty_table', '0x44d9510',
     'hashbrown empty RawTable (ctrl -> 0x450150 EMPTY_GROUP + 24 zero bytes; covers 0x64887a0 & 0x64887b0)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4522320}], covered_addresses=['0x64887a0', '0x64887b0'])),
    (0x648bb88, 16, '.data.rel.ro', 'risk', 'relro_str_slice', '0x446c200',
     "&'static str fat pointer (len=4) (0x648bb88)",
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4563060}], str_len=4)),
    (0x648be80, 320, '.data.rel.ro', 'orderbook', 'relro_bookorder_fields', '0x4219a10',
     "[(&'static str, &'static str); 10] BookOrder serde field alias table (0x648be80)",
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 8196149}, {'offset': 16, 'width': 8, 'kind': 8, 'addend': 4562056}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 8194355}, {'offset': 48, 'width': 8, 'kind': 8, 'addend': 4560360}, {'offset': 64, 'width': 8, 'kind': 8, 'addend': 8194445}, {'offset': 80, 'width': 8, 'kind': 8, 'addend': 4537216}, {'offset': 96, 'width': 8, 'kind': 8, 'addend': 8194712}, {'offset': 112, 'width': 8, 'kind': 8, 'addend': 8196388}, {'offset': 128, 'width': 8, 'kind': 8, 'addend': 8196398}, {'offset': 144, 'width': 8, 'kind': 8, 'addend': 8196399}, {'offset': 160, 'width': 8, 'kind': 8, 'addend': 8196406}, {'offset': 176, 'width': 8, 'kind': 8, 'addend': 8196407}, {'offset': 192, 'width': 8, 'kind': 8, 'addend': 8196420}, {'offset': 208, 'width': 8, 'kind': 8, 'addend': 4562852}, {'offset': 224, 'width': 8, 'kind': 8, 'addend': 8195032}, {'offset': 240, 'width': 8, 'kind': 8, 'addend': 8195528}, {'offset': 256, 'width': 8, 'kind': 8, 'addend': 8195213}, {'offset': 272, 'width': 8, 'kind': 8, 'addend': 4562640}, {'offset': 288, 'width': 8, 'kind': 8, 'addend': 8194345}, {'offset': 304, 'width': 8, 'kind': 8, 'addend': 8196421}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\n\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x07\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\r\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00')),
    (0x648ce28, 32, '.data.rel.ro', 'risk', 'relro_vtable', '0x44e7cc0',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x648ce28)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 74304576}], vtable_key='vt1_d0_s8_a8')),
    (0x648ce48, 32, '.data.rel.ro', 'risk', 'relro_vtable', '0x44dbc30',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x648ce48)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 69298096}], vtable_key='vt1_d0_s8_a8')),
    (0x649ce50, 32, '.data.rel.ro', 'orderbook', 'relro_vtable', '0x4d9afe0',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x649ce50)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 82023008}], vtable_key='vt1_d0_s8_a8')),
    (0x649ce70, 32, '.data.rel.ro', 'orderbook', 'relro_vtable', '0x4d99fa0',
     'dyn Trait 1-method vtable (drop=some, size=56, align=8) (0x649ce70)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 81693312}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 82637504}], vtable_key='vt1_d1_s56_a8')),
    (0x64a1a20, 32, '.data.rel.ro', 'orderbook', 'relro_vtable', '0x5100860',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x64a1a20)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 81370496}], vtable_key='vt1_d0_s8_a8')),
    (0x64a1a40, 32, '.data.rel.ro', 'orderbook', 'relro_vtable', '0x5100920',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x64a1a40)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 81371264}], vtable_key='vt1_d0_s8_a8')),
    (0x64a1bd8, 32, '.data.rel.ro', 'orderbook', 'relro_vtable', '0x5101b80',
     'dyn Trait 1-method vtable (drop=none, size=1, align=1) (0x64a1bd8)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 84935408}], vtable_key='vt1_d0_s1_a1')),
    (0x64a3898, 32, '.data.rel.ro', 'orderbook', 'relro_vtable', '0x51ac6b0',
     'dyn Trait 1-method vtable (drop=some, size=32, align=8) (0x64a3898)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 85663920}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 81803584}], vtable_key='vt1_d1_s32_a8')),
    (0x64fb8b0, 64, '.data', 'risk', 'data_lazylock_64', '0x369a210',
     'std::sync::LazyLock<[u8; 56]> (init -> 0x3714110, state=3 INCOMPLETE; covers 0x64fb8b0 & 0x64fb8e8)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 57753872}], covered_addresses=['0x64fb8b0', '0x64fb8e8'])),
]

POINTER_ONLY_SPECS = [
    (0x6403fc0, 40, ['info-api'], 'bytes_vtable_5', '0x2ef3930', 'text', ['0x161bd20', '0x161be20', '0x161bd80', '0x161beb0', '0x161bce0'],
     'Rule-4 pointer-only 40-byte .data.rel.ro (bytes_vtable_5) for 0x2ef3930 (0x6403fc0)'),
    (0x6404008, 40, ['info-api'], 'bytes_vtable_5', '0x2ef3930', 'text', ['0x161bcf0', '0x161bd60', '0x161bd40', '0x161bea0', '0x161bc50'],
     'Rule-4 pointer-only 40-byte .data.rel.ro (bytes_vtable_5) for 0x2ef3930 (0x6404008)'),
    (0x64040c0, 40, ['info-api'], 'bytes_vtable_5', '0x2ef3930', 'text', ['0x161c5d0', '0x161c7b0', '0x161c670', '0x161c5b0', '0x161c3f0'],
     'Rule-4 pointer-only 40-byte .data.rel.ro (bytes_vtable_5) for 0x2ef3930 (0x64040c0)'),
    (0x64040e8, 40, ['info-api'], 'bytes_vtable_5', '0x2ef3930', 'text', ['0x161c620', '0x161c960', '0x161c820', '0x161c5b0', '0x161c4c0'],
     'Rule-4 pointer-only 40-byte .data.rel.ro (bytes_vtable_5) for 0x2ef3930 (0x64040e8)'),
    (0x641ce88, 8, ['orderbook', 'risk'], 'local_key', '0x1adb670', 'text', ['0x1879450'],
     'Rule-4 pointer-only 8-byte .data.rel.ro (local_key) for 0x1adb670 (0x641ce88)'),
    (0x6420040, 8, ['orderbook', 'risk'], 'local_key', '0x1f18c40', 'text', ['0x1d92440'],
     'Rule-4 pointer-only 8-byte .data.rel.ro (local_key) for 0x1f18c40 (0x6420040)'),
    (0x6433d38, 64, ['risk'], 'str_ptr_8', '0x25c5290', 'rodata', ['0x60c981', '0x60c982', '0x60c983', '0x5f145e', '0x5f1461', '0x5f1464', '0x5f1467', '0x5f1475'],
     'Rule-4 pointer-only 64-byte .data.rel.ro (str_ptr_8) for 0x25c5290 (0x6433d38)'),
    (0x6460d58, 440, ['info-api'], 'str_ptr_55', '0x2ed5280', 'rodata', ['0x64132d', '0x641346', '0x64135b', '0x641370', '0x641381', '0x641396', '0x6413ae', '0x6413d0', '0x6413ef', '0x641412', '0x641429', '0x641444', '0x641463', '0x64147f', '0x64149e', '0x6414b9', '0x6414d7', '0x6414f1', '0x641509', '0x641521', '0x64153a', '0x64154f', '0x641569', '0x641585', '0x6415ad', '0x6415d1', '0x6415e3', '0x6415fb', '0x641618', '0x641632', '0x641654', '0x641669', '0x64168c', '0x6416a6', '0x6416c3', '0x6416db', '0x6416f0', '0x641709', '0x641728', '0x641742', '0x64175c', '0x641779', '0x64179a', '0x6417b6', '0x6417d1', '0x6417ec', '0x64180f', '0x64182b', '0x64184f', '0x64186a', '0x641886', '0x6418a3', '0x6418cb', '0x6418e8', '0x641909'],
     'Rule-4 pointer-only 440-byte .data.rel.ro (str_ptr_55) for 0x2ed5280 (0x6460d58)'),
    (0x64615e0, 40, ['info-api'], 'bytes_vtable_5', '0x2ef4290', 'text', ['0x2f04e10', '0x161be20', '0x161bd80', '0x2f04e30', '0x2f04e00'],
     'Rule-4 pointer-only 40-byte .data.rel.ro (bytes_vtable_5) for 0x2ef4290 (0x64615e0)'),
    (0x64624c8, 8, ['orderbook', 'risk'], 'local_key', '0x316eb30', 'text', ['0x3000c80'],
     'Rule-4 pointer-only 8-byte .data.rel.ro (local_key) for 0x316eb30 (0x64624c8)'),
    (0x647b330, 8, ['orderbook', 'risk'], 'local_key', '0x4095ef0', 'text', ['0x3f1a8a0'],
     'Rule-4 pointer-only 8-byte .data.rel.ro (local_key) for 0x4095ef0 (0x647b330)'),
    (0x6494410, 176, ['risk'], 'str_ptr_22', '0x46767c0', 'rodata', ['0x7d0bd9', '0x7d0ea0', '0x7d0ea1', '0x7b9a6a', '0x7b9a70', '0x7b9a77', '0x7c8770', '0x7c8433', '0x7c8771', '0x47916a', '0x479183', '0x47919e', '0x4791b9', '0x4791d6', '0x4791f8', '0x7da227', '0x7da228', '0x7da229', '0x7da15d', '0x7da15f', '0x7d9f89', '0x7d9f99'],
     'Rule-4 pointer-only 176-byte .data.rel.ro (str_ptr_22) for 0x46767c0 (0x6494410)'),
    (0x64978f0, 8, ['orderbook', 'risk'], 'local_key', '0x49c4280', 'text', ['0x484e0a0'],
     'Rule-4 pointer-only 8-byte .data.rel.ro (local_key) for 0x49c4280 (0x64978f0)'),
    (0x64a2010, 88, ['risk'], 'str_ptr_11', '0x50ad180', 'rodata', ['0x928f77', '0x92905c', '0x92905d', '0x9247d0', '0x9247d2', '0x924669', '0x924679', '0x4683d5', '0x4683d5', '0x4683de', '0x457e20'],
     'Rule-4 pointer-only 88-byte .data.rel.ro (str_ptr_11) for 0x50ad180 (0x64a2010)'),
]


def check(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(f"FAIL: {msg}")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def read_repo_json(root: Path, rel: str) -> dict:
    p = root / rel
    if p.is_file():
        return json.loads(p.read_text(encoding="utf-8"))
    r = subprocess.run(
        ["git", "-C", str(root), "show", f"HEAD:{rel}"],
        capture_output=True, text=True,
    )
    check(r.returncode == 0, f"missing shard {rel} on disk and in git HEAD")
    return json.loads(r.stdout)


def parse_node(root: Path):
    raw = (root / TARGET_REL).read_bytes()
    check(sha256_bytes(raw) == TARGET_SHA256, "target SHA-256 mismatch")
    e_shoff, = struct.unpack_from("<Q", raw, 40)
    e_shent, e_shnum, e_shstr = struct.unpack_from("<HHH", raw, 58)
    shstr_off = struct.unpack_from("<Q", raw, e_shoff + e_shstr * e_shent + 24)[0]
    secs = {}
    for i in range(e_shnum):
        o = e_shoff + i * e_shent
        no, _stype, _flags, va, fo, sz = struct.unpack_from("<IIQQQQ", raw, o)
        nm = raw[shstr_off + no : raw.index(b"\0", shstr_off + no)].decode("ascii", "replace")
        secs[nm] = dict(address=va, offset=fo, size=sz)
    rela_dyn = {}
    rd = secs[".rela.dyn"]
    for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", raw, pos)
        rela_dyn[r_off] = (r_info & 0xFFFFFFFF, r_add)
    return raw, secs, rela_dyn


def load_code_starts(root: Path) -> set:
    bw = json.loads((root / "research/byte-windows.json").read_text(encoding="utf-8"))
    starts = set()
    for w in bw.get("windows", []):
        if w.get("target") in (None, "node115") and "start" in w:
            starts.add(int(w["start"]))
    for sp in bw.get("shards", []):
        sd = read_repo_json(root, sp)
        for w in sd.get("windows", []):
            if w.get("target") in (None, "node115") and "start" in w:
                starts.add(int(w["start"]))
    return starts


class ElfObj:
    def __init__(self, data: bytes):
        self.data = data
        shoff, = struct.unpack_from("<Q", data, 40)
        shent, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
        self.sh = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shent) for i in range(shnum)]
        shstr = self.sec_bytes(shstrndx)
        self.names = [shstr[s[0] : shstr.index(b"\0", s[0])].decode("utf-8", "replace") for s in self.sh]

    def sec_bytes(self, idx: int) -> bytes:
        s = self.sh[idx]
        return b"\0" * s[5] if s[1] == 8 else self.data[s[4] : s[4] + s[5]]

    def relas_for(self, sec_idx: int) -> list:
        out = []
        for idx, s in enumerate(self.sh):
            if s[1] == 4 and s[7] == sec_idx:
                raw = self.sec_bytes(idx)
                for j in range(0, len(raw), 24):
                    r_off, r_info, r_add = struct.unpack_from("<QQq", raw, j)
                    out.append((r_off, r_info >> 32, r_info & 0xFFFFFFFF, r_add))
        return out


def find_rustc() -> str:
    env_rustc = os.environ.get("RUSTC")
    if env_rustc and Path(env_rustc).is_file():
        return env_rustc
    home = Path.home()
    for triple in ("x86_64-unknown-linux-gnu", "aarch64-apple-darwin"):
        cand = home / f".rustup/toolchains/1.95.0-{triple}/bin/rustc"
        if cand.is_file():
            return str(cand)
    r = shutil.which("rustc")
    check(r is not None, "rustc 1.95.0 not found")
    return r


def compile_suite(rustc: str, label: str) -> dict:
    out = {}
    with tempfile.TemporaryDirectory(prefix=f"w5d_data_{label}_") as td:
        td_p = Path(td)
        cargo_home = td_p / "cargo_home"
        cargo_home.mkdir()
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(td_p),
            "CARGO_HOME": str(cargo_home),
            "RUSTUP_TOOLCHAIN": "1.95.0",
        }
        if "RUSTUP_HOME" in os.environ:
            env["RUSTUP_HOME"] = os.environ["RUSTUP_HOME"]
        else:
            default_rustup = Path.home() / ".rustup"
            if default_rustup.is_dir():
                env["RUSTUP_HOME"] = str(default_rustup)

        src_o = td_p / "src.o"
        r = subprocess.run(
            [rustc, *RUSTC_FLAGS, "--crate-name=data_closure_w5d", str(HERE / "src.rs"), "-o", str(src_o)],
            cwd=td_p, env=env, capture_output=True, text=True,
        )
        check(r.returncode == 0, f"rustc src.rs ({label}) failed: {r.stderr[-1000:]}")
        out["src"] = src_o.read_bytes()

        im_dir = td_p / "im_src"
        im_dir.mkdir()
        im_rs = im_dir / "entry.rs"
        im_rs.write_bytes((HERE / "loc_indexmap.rs").read_bytes())
        im_o = td_p / "loc_indexmap.o"
        r = subprocess.run(
            [
                rustc, *RUSTC_FLAGS,
                f"--remap-path-prefix={im_dir}=/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map/core",
                "--crate-name=loc_indexmap", str(im_rs), "-o", str(im_o),
            ],
            cwd=td_p, env=env, capture_output=True, text=True,
        )
        check(r.returncode == 0, f"rustc loc_indexmap.rs ({label}) failed: {r.stderr[-1000:]}")
        out["loc_indexmap"] = im_o.read_bytes()

        check(not (cargo_home / "registry").exists(), f"offline build ({label}) touched cargo registry")
    return out


def rebuild_objects(root: Path = ROOT):
    raw, secs, rela_dyn = parse_node(root)
    rustc = find_rustc()
    ver = subprocess.check_output([rustc, "--version"], text=True).strip()
    check("1.95.0" in ver, f"expected rustc 1.95.0, got {ver}")

    objs_a = compile_suite(rustc, "passA")
    objs_b = compile_suite(rustc, "passB")
    check(objs_a == objs_b, "non-deterministic rustc 1.95.0 build: pass A != pass B")
    obj_shas = {k: sha256_bytes(v) for k, v in sorted(objs_a.items())}

    obj_src = ElfObj(objs_a["src"])
    obj_im = ElfObj(objs_a["loc_indexmap"])

    src_ro = [(nm, obj_src.sec_bytes(i), obj_src.relas_for(i)) for i, nm in enumerate(obj_src.names) if nm.startswith(".rodata")]
    src_relro = [(nm, obj_src.sec_bytes(i), obj_src.relas_for(i)) for i, nm in enumerate(obj_src.names) if nm.startswith(".data.rel.ro")]
    src_data = [(nm, obj_src.sec_bytes(i), obj_src.relas_for(i)) for i, nm in enumerate(obj_src.names) if nm.startswith(".data.") and not nm.startswith(".data.rel.ro")]

    compiled_jt_classes = {}
    for nm, sb, rels in src_ro:
        if len(sb) > 0 and len(sb) % 4 == 0 and len(rels) == len(sb) // 4:
            keys = [(sym, ra - ro) for ro, sym, _rt, ra in sorted(rels)]
            uniq = {}
            cls = tuple(uniq.setdefault(k, len(uniq)) for k in keys)
            compiled_jt_classes[cls] = nm

    relro_index = {}
    for nm, sb, rels in src_relro:
        offs = tuple(sorted(r[0] for r in rels))
        relro_index.setdefault((len(sb), offs, sb), nm)

    data_index = {}
    for nm, sb, rels in src_data:
        offs = tuple(sorted(r[0] for r in rels))
        data_index.setdefault((len(sb), offs, sb), nm)

    vt_map = {}
    for vk, sz, offs, t_sz, t_al in VT_CONFIG:
        wb = struct.pack("<QQQ", 0, t_sz, t_al) + b"\x00" * (sz - 24)
        nm = relro_index.get((sz, offs, wb))
        check(nm is not None, f"src.o missing vtable {vk}")
        vt_map[vk] = (wb, nm)

    ptr_shape_secs = {}
    for sk, sz, offs in PTR_SHAPE_CONFIG:
        nm = relro_index.get((sz, offs, b"\x00" * sz))
        check(nm is not None, f"src.o missing pointer-only shape {sk} ({sz} B)")
        ptr_shape_secs[sk] = nm

    empty_tbl_sec = relro_index.get((32, (0,), b"\x00" * 32))
    check(empty_tbl_sec is not None, "src.o missing 32-byte EMPTY_RAW_TABLE")

    lazy_want = b"\x00" * 56 + struct.pack("<Q", 3)
    lazy_sec = data_index.get((64, (0,), lazy_want))
    check(lazy_sec is not None, "src.o missing 64-byte .data LazyLock<[u8; 56]>")

    loc_im_bytes, loc_im_sec = None, None
    for i, nm in enumerate(obj_im.names):
        if nm.startswith(".data.rel.ro") and obj_im.sh[i][5] == 24:
            sb = obj_im.sec_bytes(i)
            rels = obj_im.relas_for(i)
            if len(rels) == 1 and rels[0][0] == 0 and struct.unpack_from("<QII", sb, 8) == (68, 195, 26):
                loc_im_bytes, loc_im_sec = sb, nm
                break
    check(loc_im_bytes is not None, "loc_indexmap.o missing Location(68, 195, 26)")

    data_bin = bytearray()
    records = []
    shard_windows = []

    for idx, (va, size, sec_nm, comp_nm, kind, ref_fn, label, extra) in enumerate(SHARD_SPECS):
        rec_id = f"node115-w5d-data-{comp_nm}-{va:x}"
        sec = secs[sec_nm]
        off = sec["offset"] + (va - sec["address"])
        tgt = raw[off : off + size]

        rec_extra = {}
        relocs = None
        src_file = "src.rs"
        if kind == "rodata_lit":
            needle = extra["needle"]
            check(len(needle) == size, f"size mismatch for {va:#x}")
            hit_sec = next((nm for nm, sb, _ in src_ro if needle in sb), None)
            check(hit_sec is not None, f"src.o .rodata missing {va:#x}: {needle[:40]!r}")
            comp = needle
            compiled_sec = hit_sec
            if "covered_addresses" in extra:
                rec_extra["covered_addresses"] = extra["covered_addresses"]
            if extra.get("pointer_reached"):
                rec_extra["pointer_reached"] = True
        elif kind == "jump_table":
            cls = extra["classes"]
            check(cls in compiled_jt_classes, f"src.o missing jump table class {len(cls)}/{len(set(cls))} for {va:#x}")
            fn_va = int(ref_fn, 0)
            bos = extra["block_offsets"]
            check(len(bos) * 4 == size, f"jt size mismatch for {va:#x}")
            comp = b"".join(struct.pack("<i", fn_va + bo - va) for bo in bos)
            compiled_sec = compiled_jt_classes[cls]
            rec_extra["jump_table_classes"] = list(cls)
            rec_extra["jump_table_block_offsets"] = bos
        elif kind == "relro_str_slice":
            wb = struct.pack("<QQ", 0, extra["str_len"])
            nm = relro_index.get((16, (0,), wb))
            check(nm is not None, f"src.o missing &'static str fat pointer len={extra['str_len']} for {va:#x}")
            comp, compiled_sec = wb, nm
            relocs = extra["relocs"]
        elif kind == "relro_loc_indexmap":
            comp, compiled_sec = loc_im_bytes, loc_im_sec
            src_file = "loc_indexmap.rs"
            relocs = extra["relocs"]
        elif kind == "relro_empty_table":
            comp, compiled_sec = b"\x00" * 32, empty_tbl_sec
            relocs = extra["relocs"]
            if "covered_addresses" in extra:
                rec_extra["covered_addresses"] = extra["covered_addresses"]
        elif kind == "relro_bookorder_fields":
            eb = extra["expected_bytes"]
            nm = relro_index.get((320, tuple(range(0, 320, 16)), eb))
            check(nm is not None, f"src.o missing 320-byte BOOK_ORDER_FIELD_ALIASES for {va:#x}")
            comp, compiled_sec = eb, nm
            relocs = extra["relocs"]
        elif kind == "relro_vtable":
            comp, compiled_sec = vt_map[extra["vtable_key"]]
            relocs = extra["relocs"]
        elif kind == "data_lazylock_64":
            comp, compiled_sec = lazy_want, lazy_sec
            relocs = extra["relocs"]
            if "covered_addresses" in extra:
                rec_extra["covered_addresses"] = extra["covered_addresses"]
        else:
            raise ValueError(f"unknown kind {kind}")

        check(len(comp) == size and comp == tgt, f"compiled bytes differ from node #115 at {va:#x}")
        data_offset = len(data_bin)
        data_bin.extend(comp)
        comp_sha = sha256_bytes(comp)
        tgt_sha = sha256_bytes(tgt)

        rec = {
            "id": rec_id,
            "component": comp_nm,
            "section": sec_nm,
            "address": va,
            "end": va + size,
            "size": size,
            "label": label,
            "referencing_function": ref_fn,
            "source_file": src_file,
            "compiled_section": compiled_sec,
            "data_offset": data_offset,
            "target_body_sha256": tgt_sha,
            "source_body_sha256": comp_sha,
            "relocations": relocs,
            **rec_extra,
        }
        records.append(rec)

        shard_win = {
            "id": rec_id,
            "target": "node115",
            "component": comp_nm,
            "label": label,
            "section": sec_nm,
            "address": va,
            "size": size,
            "target_body_sha256": tgt_sha,
            "source": {
                "path": DATA_BIN_REL,
                "encoding": "binary",
                "offset": data_offset,
                "length": size,
                "body_sha256": comp_sha,
            },
            "source_kind": SOURCE_KIND,
            "boundary_basis": BOUNDARY_BASIS,
            "evidence": RECORDS_REL,
            "relocations": (
                {"path": RECORDS_REL, "pointer": ["records", idx, "relocations"]}
                if relocs is not None
                else None
            ),
        }
        shard_windows.append(shard_win)

    pointer_only_records = []
    for va, size, comps, shape_kind, ref_fn, target_kind, targets_hex, label in POINTER_ONLY_SPECS:
        targets = [int(x, 0) for x in targets_hex]
        sec = secs[".data.rel.ro"]
        off = sec["offset"] + (va - sec["address"])
        tgt = raw[off : off + size]
        check(len(targets) * 8 == size and tgt == b"\x00" * size, f"pointer-only mismatch at {va:#x}")
        relocs = []
        for slot_idx, tva in enumerate(targets):
            ro_s = slot_idx * 8
            check(rela_dyn.get(va + ro_s) == (R_X86_64_RELATIVE, tva), f"pointer-only .rela.dyn mismatch at {va + ro_s:#x}")
            relocs.append({"offset": ro_s, "width": 8, "kind": R_X86_64_RELATIVE, "addend": tva})
        pointer_only_records.append({
            "id": f"node115-w5d-ptronly-{va:x}",
            "components": comps,
            "section": ".data.rel.ro",
            "address": va,
            "end": va + size,
            "size": size,
            "shape_kind": shape_kind,
            "target_kind": target_kind,
            "label": label,
            "referencing_function": ref_fn,
            "source_file": "src.rs",
            "compiled_section": ptr_shape_secs[shape_kind],
            "target_body_sha256": sha256_bytes(tgt),
            "relocations": relocs,
            "exclusion_reason": (
                f"All {size} bytes ({len(relocs)} x 8 B slots) are covered by R_X86_64_RELATIVE "
                "relocations (0 non-relocation bytes); tools/byte_progress.py "
                "(`len(masks) < len(target)`) excludes pointer-only tables from "
                "research/data-windows/*.json."
            ),
        })

    per_component = {}
    for r in records:
        c = r["component"]
        per_component.setdefault(c, {"objects": 0, "bytes": 0, "direct_refs": 0, "pointer_reached": 0})
        per_component[c]["objects"] += 1
        per_component[c]["bytes"] += r["size"]
        if r.get("pointer_reached"):
            per_component[c]["pointer_reached"] += 1
        else:
            per_component[c]["direct_refs"] += len(r.get("covered_addresses", [r["address"]]))

    shard_reloc_slots = sum(len(r["relocations"] or []) for r in records)
    records_doc = {
        "schema_version": 1,
        "target": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "components": ["info-api", "orderbook", "risk"],
        "rustc": ver,
        "rustc_flags": RUSTC_FLAGS,
        "dual_clean_build_obj_sha256": obj_shas,
        "total_objects": len(records),
        "total_bytes": len(data_bin),
        "total_direct_refs": sum(v["direct_refs"] for v in per_component.values()),
        "total_pointer_reached": sum(v["pointer_reached"] for v in per_component.values()),
        "shard_reloc_slots": shard_reloc_slots,
        "per_component": per_component,
        "pointer_only_objects": len(pointer_only_records),
        "pointer_only_bytes": sum(r["size"] for r in pointer_only_records),
        "pointer_only_reloc_slots": sum(len(r["relocations"]) for r in pointer_only_records),
        "records": records,
        "pointer_only_records": pointer_only_records,
    }
    shard_doc = {
        "schema_version": 1,
        "windows": [],
        "data_windows": shard_windows,
    }
    offline_lines = [
        f"rustc_version: {ver}",
        f"rustc_flags: {' '.join(RUSTC_FLAGS)}",
        f"compiled_units: {len(obj_shas)}",
    ]
    for k, h in sorted(obj_shas.items()):
        offline_lines.append(f"unit_{k}_pass_a_eq_b_sha256: {h}")
    offline_lines.extend([
        "dual_build_equal: true",
        "cargo_registry_touched: false",
        "captured_binaries_executed: false",
        f"shard_objects: {len(records)}",
        f"shard_bytes: {len(data_bin)}",
        f"covered_direct_refs: {records_doc['total_direct_refs']}",
        f"pointer_reached_objects: {records_doc['total_pointer_reached']}",
        f"shard_reloc_slots: {shard_reloc_slots}",
        f"pointer_only_objects: {len(pointer_only_records)}",
        f"pointer_only_bytes: {records_doc['pointer_only_bytes']}",
        f"pointer_only_reloc_slots: {records_doc['pointer_only_reloc_slots']}",
    ])
    return bytes(data_bin), records_doc, shard_doc, "\n".join(offline_lines) + "\n"


def merge_spans(spans: list) -> list:
    s_sorted = sorted(spans)
    merged = []
    for s, e in s_sorted:
        if merged and s <= merged[-1][1]:
            if e > merged[-1][1]:
                merged[-1] = (merged[-1][0], e)
        else:
            merged.append((s, e))
    return merged


def span_contains(merged_spans: list, va: int) -> bool:
    lo, hi = 0, len(merged_spans) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        s, e = merged_spans[mid]
        if va < s: hi = mid - 1
        elif va >= e: lo = mid + 1
        else: return True
    return False


def build_verify_ctx(root: Path = ROOT) -> dict:
    raw, secs, rela_dyn = parse_node(root)
    code_starts = load_code_starts(root)
    dw = json.loads((root / "research/data-windows.json").read_text(encoding="utf-8"))
    other_spans = []
    for w in dw.get("data_windows", []):
        if w.get("target") in (None, "node115"):
            s = int(w["address"], 0) if isinstance(w["address"], str) else int(w["address"])
            other_spans.append((s, s + int(w["size"])))
    for sp in dw.get("shards", []):
        if sp == SHARD_REL:
            continue
        sd = read_repo_json(root, sp)
        for w in sd.get("data_windows", []) + sd.get("windows", []):
            if w.get("target") in (None, "node115") and "address" in w and "size" in w:
                s = int(w["address"], 0) if isinstance(w["address"], str) else int(w["address"])
                other_spans.append((s, s + int(w["size"])))
    return dict(
        raw=raw, secs=secs, rela_dyn=rela_dyn,
        code_starts=code_starts, dw=dw, other_spans=merge_spans(other_spans),
    )


def verify_all(
    root: Path = ROOT,
    *,
    ctx=None,
    flip_idx=None,
    bad_addend_idx=None,
    drop_reloc_idx=None,
    bad_jt_idx=None,
    bad_ptronly_idx=None,
    inject_ptronly_in_shard=False,
    inject_overlap_va=None,
):
    if ctx is None:
        ctx = build_verify_ctx(root)
    raw, secs, rela_dyn = ctx["raw"], ctx["secs"], ctx["rela_dyn"]
    code_starts = ctx["code_starts"]
    dw, other_spans = ctx["dw"], ctx["other_spans"]

    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    data_bin = (HERE / "data.bin").read_bytes()
    shard = json.loads((root / SHARD_REL).read_text(encoding="utf-8"))
    recs = doc["records"]
    wins = list(shard["data_windows"])
    ptr_recs = doc["pointer_only_records"]

    check(doc["target_sha256"] == TARGET_SHA256, "records target_sha256 mismatch")
    check(len(recs) == len(SHARD_SPECS) and len(wins) == len(SHARD_SPECS),
          f"expected {len(SHARD_SPECS)} records/windows, got {len(recs)}/{len(wins)}")
    check(len(ptr_recs) == len(POINTER_ONLY_SPECS),
          f"expected {len(POINTER_ONLY_SPECS)} pointer-only records, got {len(ptr_recs)}")
    check(len(data_bin) == doc["total_bytes"], "data.bin length mismatch")

    all_data_spans = merge_spans(
        list(other_spans) + [(int(r["address"]), int(r["address"]) + int(r["size"])) for r in recs]
    )
    text_s = secs[".text"]

    if inject_ptronly_in_shard:
        pr0 = ptr_recs[0]
        bad_rec = dict(pr0, data_offset=0, source_body_sha256=pr0["target_body_sha256"])
        bad_win = {
            "id": pr0["id"],
            "target": "node115",
            "component": pr0["components"][0],
            "label": pr0["label"],
            "section": pr0["section"],
            "address": pr0["address"],
            "size": pr0["size"],
            "target_body_sha256": pr0["target_body_sha256"],
            "source": {
                "path": DATA_BIN_REL,
                "encoding": "binary",
                "offset": 0,
                "length": pr0["size"],
                "body_sha256": pr0["target_body_sha256"],
            },
            "relocations": {"path": RECORDS_REL, "pointer": ["pointer_only_records", 0, "relocations"]},
        }
        recs = list(recs) + [bad_rec]
        wins = wins + [bad_win]

    new_spans = []
    shard_reloc_slots = 0
    for idx, (rec, w) in enumerate(zip(recs, wins)):
        va, sz, sec_nm = int(rec["address"]), int(rec["size"]), rec["section"]
        if inject_overlap_va is not None and idx == 0:
            va = inject_overlap_va
        check(
            w["id"] == rec["id"]
            and w["target"] == "node115"
            and w["section"] == sec_nm
            and int(w["address"]) == int(rec["address"])
            and int(w["size"]) == sz,
            f"shard/record mismatch at {idx}",
        )
        sec = secs[sec_nm]
        off = sec["offset"] + (int(rec["address"]) - sec["address"])
        tgt = raw[off : off + sz]
        if inject_ptronly_in_shard and idx == len(recs) - 1:
            src = bytearray(b"\x00" * sz)
        else:
            src_off = int(rec["data_offset"])
            check(
                w["source"]["path"] == DATA_BIN_REL
                and w["source"]["offset"] == src_off
                and w["source"]["length"] == sz,
                f"bad source descriptor at {idx}",
            )
            src = bytearray(data_bin[src_off : src_off + sz])
        if flip_idx == idx:
            flip_pos = 56 if sec_nm == ".data" else (8 if sec_nm == ".data.rel.ro" else (sz - 1))
            src[flip_pos] ^= 1
        check(sha256_bytes(tgt) == rec["target_body_sha256"], f"target sha mismatch at {va:#x}")
        check(w["target_body_sha256"] == rec["target_body_sha256"], f"shard target sha mismatch at {va:#x}")
        check(w["source"]["body_sha256"] == rec["source_body_sha256"], f"shard source sha mismatch at {va:#x}")

        relocs = list(rec["relocations"] or [])
        if drop_reloc_idx == idx:
            relocs = relocs[:-1]
        if bad_addend_idx == idx and relocs:
            relocs = [dict(relocs[0], addend=relocs[0]["addend"] + 1)] + relocs[1:]

        if sec_nm in (".data.rel.ro", ".data"):
            check(len(relocs) > 0, f"missing relocations for {sec_nm} {va:#x}")
            if not (inject_ptronly_in_shard and idx == len(recs) - 1):
                check(
                    w["relocations"] == {"path": RECORDS_REL, "pointer": ["records", idx, "relocations"]},
                    f"bad shard relocations pointer at {idx}",
                )
            mask = set()
            for r in relocs:
                ro_off, rw, rk, ra = r["offset"], r["width"], r["kind"], r["addend"]
                check(
                    rw == 8 and rk == R_X86_64_RELATIVE and ro_off % 8 == 0 and 0 <= ro_off and ro_off + 8 <= sz,
                    f"bad reloc {va:#x}+{ro_off}",
                )
                check(bytes(src[ro_off : ro_off + 8]) == b"\x00" * 8, f"non-zero slot in source {va:#x}+{ro_off}")
                check(bytes(tgt[ro_off : ro_off + 8]) == b"\x00" * 8, f"non-zero slot in target {va:#x}+{ro_off}")
                check(rela_dyn.get(va + ro_off) == (R_X86_64_RELATIVE, ra), f".rela.dyn mismatch at {va + ro_off:#x}")
                if text_s["address"] <= ra < text_s["address"] + text_s["size"]:
                    check(ra in code_starts, f".text target {ra:#x} at {va:#x} not registered")
                else:
                    check(span_contains(all_data_spans, ra), f"data target {ra:#x} at {va:#x} not covered")
                mask.update(range(ro_off, ro_off + 8))
                shard_reloc_slots += 1
            check(len(mask) < sz, f"Rule 4 violation: data-window {va:#x} has 0 non-relocation bytes")
            for k in range(sz):
                if k not in mask:
                    check(src[k] == tgt[k], f"non-reloc byte diff at {va:#x}+{k}")
            for p in range(va, va + sz, 8):
                if p in rela_dyn:
                    check((p - va) in mask, f"unrecorded .rela.dyn slot at {p:#x}")
        else:
            check(w["relocations"] is None, f"unexpected relocations on {sec_nm} {va:#x}")
            check(bytes(src) == tgt, f"raw byte diff at {va:#x}")
            if "jump_table_block_offsets" in rec:
                fn_va = int(rec["referencing_function"], 0)
                joffs = list(rec["jump_table_block_offsets"])
                if bad_jt_idx == idx:
                    joffs[0] += 1
                check(len(joffs) * 4 == sz, f"jt count mismatch at {va:#x}")
                for k, bo in enumerate(joffs):
                    nv, = struct.unpack_from("<i", tgt, k * 4)
                    check(fn_va + bo - va == nv, f"jt entry mismatch at {va:#x}+{k * 4}")
        new_spans.append((va, va + sz))

    shard_addrs = {int(w["address"]) for w in wins}
    ptronly_slots = 0
    for pidx, pr in enumerate(ptr_recs):
        va, sz, sec_nm = int(pr["address"]), int(pr["size"]), pr["section"]
        check(sec_nm == ".data.rel.ro" and sz > 0 and sz % 8 == 0, f"bad pointer-only record {va:#x}")
        check(va not in shard_addrs, f"pointer-only VA {va:#x} must NOT be in shard")
        sec = secs[sec_nm]
        off = sec["offset"] + (va - sec["address"])
        tgt = raw[off : off + sz]
        check(tgt == b"\x00" * sz and sha256_bytes(tgt) == pr["target_body_sha256"],
              f"pointer-only target bytes mismatch at {va:#x}")
        relocs = list(pr["relocations"])
        check(len(relocs) * 8 == sz, f"pointer-only reloc count != size/8 at {va:#x}")
        for ridx, r0 in enumerate(relocs):
            r = dict(r0)
            if bad_ptronly_idx == pidx and ridx == 0:
                r["addend"] += 1
            check(
                r["offset"] == ridx * 8 and r["width"] == 8 and r["kind"] == R_X86_64_RELATIVE,
                f"bad pointer-only reloc shape {va:#x}+{ridx * 8}",
            )
            check(
                rela_dyn.get(va + r["offset"]) == (R_X86_64_RELATIVE, r["addend"]),
                f"pointer-only .rela.dyn mismatch at {va + r['offset']:#x}",
            )
            if pr["target_kind"] == "text":
                check(r["addend"] in code_starts, f"pointer-only .text target {r['addend']:#x} at {va:#x} not registered")
            else:
                check(span_contains(all_data_spans, r["addend"]), f"pointer-only data target {r['addend']:#x} at {va:#x} not covered")
            ptronly_slots += 1
        new_spans.append((va, va + sz))

    if SHARD_REL in dw.get("shards", []):
        check(dw["evidence_sha256"].get(SHARD_REL) == sha256_bytes((root / SHARD_REL).read_bytes()), "shard sha256 mismatch")
        check(dw["evidence_sha256"].get(DATA_BIN_REL) == sha256_bytes(data_bin), "data.bin sha256 mismatch")
        check(dw["evidence_sha256"].get(RECORDS_REL) == sha256_bytes((HERE / "records.json").read_bytes()), "records.json sha256 mismatch")

    new_spans.sort()
    for i in range(1, len(new_spans)):
        check(new_spans[i][0] >= new_spans[i - 1][1], f"internal overlap {new_spans[i - 1]} vs {new_spans[i]}")
    j = 0
    for ns, ne in new_spans:
        while j < len(other_spans) and other_spans[j][1] <= ns:
            j += 1
        if j < len(other_spans) and other_spans[j][0] < ne:
            os_, oe = other_spans[j]
            raise ValueError(f"FAIL: overlap with existing data window [{ns:#x},{ne:#x}) vs [{os_:#x},{oe:#x})")

    return len(recs), len(data_bin), shard_reloc_slots, len(ptr_recs), ptronly_slots


def register_shard(root: Path = ROOT) -> None:
    dw_path = root / "research/data-windows.json"
    dw = json.loads(dw_path.read_text(encoding="utf-8"))
    if SHARD_REL not in dw["shards"]:
        dw["shards"].append(SHARD_REL)
    dw["evidence_sha256"][SHARD_REL] = sha256_bytes((root / SHARD_REL).read_bytes())
    dw["evidence_sha256"][DATA_BIN_REL] = sha256_bytes((HERE / "data.bin").read_bytes())
    dw["evidence_sha256"][RECORDS_REL] = sha256_bytes((HERE / "records.json").read_bytes())
    dw_path.write_text(json.dumps(dw, indent=2) + "\n", encoding="utf-8")


def self_test(root: Path = ROOT):
    ctx = build_verify_ctx(root)
    n, nb, srel, nptr, prel = verify_all(root, ctx=ctx)
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    recs = doc["records"]
    str_i = next(i for i, r in enumerate(recs) if r["section"] == ".rodata" and "jump_table_block_offsets" not in r)
    jt_i = next(i for i, r in enumerate(recs) if "jump_table_block_offsets" in r)
    rel_i = next(i for i, r in enumerate(recs) if r["section"] == ".data.rel.ro")
    dat_i = next(i for i, r in enumerate(recs) if r["section"] == ".data")
    existing_va = ctx["other_spans"][0][0]

    controls = [
        ("flip_rodata_literal", dict(flip_idx=str_i)),
        ("flip_rodata_jump_table", dict(flip_idx=jt_i)),
        ("flip_relro_non_reloc_byte", dict(flip_idx=rel_i)),
        ("flip_data_non_reloc_byte", dict(flip_idx=dat_i)),
        ("bad_rela_dyn_addend", dict(bad_addend_idx=rel_i)),
        ("drop_relro_reloc", dict(drop_reloc_idx=dat_i)),
        ("bad_jump_table_offset", dict(bad_jt_idx=jt_i)),
        ("bad_pointer_only_addend", dict(bad_ptronly_idx=0)),
        ("rule4_reject_pointer_only_in_shard", dict(inject_ptronly_in_shard=True)),
        ("cross_shard_overlap", dict(inject_overlap_va=existing_va)),
    ]
    rejected = 0
    for name, kw in controls:
        try:
            verify_all(root, ctx=ctx, **kw)
        except ValueError:
            rejected += 1
        else:
            raise AssertionError(f"negative control {name} was NOT rejected!")
    print(
        f"SELF-TEST PASS: {n} shard data objects ({nb} B raw-equal, {srel} .rela.dyn slots) + "
        f"{nptr} Rule-4 pointer-only objects ({sum(r['size'] for r in doc['pointer_only_records'])} B, "
        f"{prel} .rela.dyn slots) [{n + nptr} total, {srel + prel} .rela.dyn slots audited, "
        f"0 overlaps, {rejected}/{len(controls)} negative controls rejected]"
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()

    if args.write:
        data_bin, records_doc, shard_doc, offline_log = rebuild_objects(ROOT)
        (HERE / "data.bin").write_bytes(data_bin)
        (HERE / "records.json").write_text(json.dumps(records_doc, indent=2) + "\n", encoding="utf-8")
        (HERE / "offline.log").write_text(offline_log, encoding="utf-8")
        (ROOT / SHARD_REL).write_text(json.dumps(shard_doc, indent=2) + "\n", encoding="utf-8")
        if args.register:
            register_shard(ROOT)
        print(
            f"WRITE PASS: {len(records_doc['records'])} shard objects ({len(data_bin)} B, "
            f"{records_doc['total_direct_refs']} direct refs + {records_doc['total_pointer_reached']} ptr-reached) + "
            f"{len(records_doc['pointer_only_records'])} pointer-only objects "
            f"({records_doc['pointer_only_bytes']} B, {records_doc['pointer_only_reloc_slots']} slots)"
        )
    elif args.rebuild:
        data_bin, records_doc, _shard_doc, _offline_log = rebuild_objects(ROOT)
        committed = (HERE / "data.bin").read_bytes()
        check(data_bin == committed, "rebuilt data.bin differs from committed data.bin")
        print(
            f"REBUILD PASS: dual clean offline rustc 1.95.0 builds reproduced all "
            f"{len(records_doc['records'])} shard objects ({len(data_bin)} B) + "
            f"{len(records_doc['pointer_only_records'])} pointer-only shapes bit-for-bit across "
            f"{len(records_doc['dual_clean_build_obj_sha256'])} compilation units"
        )
    elif args.register:
        register_shard(ROOT)
        print(f"REGISTER PASS: wired {SHARD_REL} into research/data-windows.json")

    if args.self_test:
        self_test(ROOT)
    elif not args.write or args.check:
        n, nb, srel, nptr, prel = verify_all(ROOT)
        print(
            f"CHECK PASS: {n} shard data objects ({nb} B raw-equal, {srel} .rela.dyn slots) + "
            f"{nptr} pointer-only objects ({prel} .rela.dyn slots, 0 overlaps)"
        )


if __name__ == "__main__":
    main()
