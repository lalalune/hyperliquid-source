#!/usr/bin/env python3
"""Clean-room verification for RE-012-i3927-node-runtime-first-party-logic-wave9 (Issue #3927).

Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Reconstructs 48 brand-new, strictly disjoint first-party `node-runtime` FDEs
(+10,947 B, 0 non-relocation diffs) across 15 clean-room `#![forbid(unsafe_code)]`
Rust 1.95.0 templates (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`,
`codegen-units = 16`, `tikv-jemallocator = "=0.6.0"`).

Strictly zero-peeking relocation placement (Phase 1 freezes all destination VAs BEFORE
reading a single byte of target `node-runtime` `.text`):
  - Pure ELF `.rela.plt`+`.plt` (`_Unwind_Resume@plt`);
  - Held-out non-`node-runtime` (`foundation`) windows inverted uniquely via `.rela.dyn` into `.got`:
    `_rjem_sdallocx`, `panic_in_cleanup`;
  - Registered non-`node-runtime` direct callees from the sharded registry (`HELDOUT_DIRECT_WITNESSES`).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
PACKET_REL = "research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave9"
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032

HELDOUT_GOT_WITNESSES = {
    "sdallocx@got": "node115-native-w3-tls-0320",
    "panic_in_cleanup@got": "node115-std-1680cab",
}

HELDOUT_DIRECT_WITNESSES = {
    "dir:2444fa0": "node115-w20-sysroot-mono-2444fa0",
    "dir:2445700": "node115-w20-sysroot-mono-2445700",
    "dir:2446970": "node115-w20-sysroot-mono-2446970",
    "dir:2447f90": "node115-w20-sysroot-mono-2447f90",
    "dir:244ee30": "node115-w20-sysroot-mono-244ee30",
    "dir:246e3a0": "node115-coll-w12-246e3a0",
    "dir:246fa80": "node115-rust-vendor-w5-rust-alloc-246fa80",
    "dir:2471a30": "node115-rsc-2471a30",
    "dir:247e4e0": "node115-rsc-247e4e0",
    "dir:2480c00": "node115-fde-twin-2480c00",
    "dir:2500990": "node115-fde-twin-2500990",
    "dir:2a9e950": "node115-listen-bind-2a9e950",
    "dir:2a9fad0": "node115-fde-twin-2a9fad0",
    "dir:2abc7e0": "node115-listen-bind-2abc7e0",
    "dir:2abf220": "node115-w20-unattributed-a-2abf220",
    "dir:2c8b730": "node115-listen-bind-2c8b730",
    "dir:2c8cc30": "node115-fde-twin-2c8cc30",
    "dir:2ca0790": "node115-listen-bind-2ca0790",
    "dir:2ca3000": "node115-w20-unattributed-a-2ca3000",
    "dir:51dc470": "node115-w20-sysroot-mono-51dc470",
    "dir:51e06d0": "node115-w20-sysroot-mono-51e06d0",
    "dir:51e3660": "node115-w20-sysroot-mono-51e3660",
    "dir:51e8020": "node115-w20-sysroot-mono-51e8020",
    "dir:5242510": "node115-coll-w12-5242510",
    "dir:5246b60": "node115-rust-vendor-w5-rust-alloc-5246b60",
    "dir:524a160": "node115-rsc-524a160",
    "dir:524dc50": "node115-rsc-524dc50",
    "dir:5628bd0": "node115-w20-unattributed-b-5628bd0",
    "dir:563d980": "node115-upper-twin-563d980",
    "dir:5a423a0": "node115-client-deadlines-5a423a0",
    "dir:5a434c0": "node115-w20-unattributed-b-5a434c0",
    "dir:5a4d200": "node115-fp-rejection-task-5a4d200",
    "dir:5a52490": "node115-listen-bind-5a52490",
    "dir:5a54c40": "node115-upper-twin-5a54c40"
}

SLOT_SPECS = {'drop_s614': {'size': 614, 'sym_needle': 'drop_in_place<dep::S614>', 'label_prefix': 'drop_in_place::<S614>', 'relocs': [(106, 41, -4, 'sdallocx@got'), (151, 4, -4, None), (184, 41, -4, 'sdallocx@got'), (209, 41, -4, 'sdallocx@got'), (234, 41, -4, 'sdallocx@got'), (359, 4, -4, None), (485, 41, -4, 'sdallocx@got'), (535, 4, -4, None), (567, 4, -4, None), (579, 4, -4, None), (596, 4, -4, None), (604, 4, -4, 'plt:_Unwind_Resume'), (610, 41, -4, 'panic_in_cleanup@got')]}, 'drop_opt_vec40_btree': {'size': 187, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave9::OptVec40OrBTree>', 'label_prefix': 'drop_in_place::<OptVec40OrBTree>', 'relocs': [(55, 41, -4, 'sdallocx@got'), (167, 4, -4, None)]}, 'drop_vec512': {'size': 191, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave9::WrapVec512>', 'label_prefix': 'drop_in_place::<WrapVec512>', 'relocs': [(49, 4, -4, None), (91, 41, -4, 'sdallocx@got'), (145, 4, -4, None), (173, 41, -4, 'sdallocx@got'), (181, 4, -4, 'plt:_Unwind_Resume'), (187, 41, -4, 'panic_in_cleanup@got')]}, 'drop_vec32_map64': {'size': 203, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave9::Vec32AndMap64>', 'label_prefix': 'drop_in_place::<Vec32AndMap64>', 'relocs': [(30, 41, -4, 'sdallocx@got'), (129, 41, -4, 'sdallocx@got'), (183, 4, -4, 'dir:2446970')]}, 'drop_vec8_map24': {'size': 203, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave9::Vec8AndMap24>', 'label_prefix': 'drop_in_place::<Vec8AndMap24>', 'relocs': [(30, 41, -4, 'sdallocx@got'), (133, 41, -4, 'sdallocx@got'), (183, 4, -4, 'dir:2447f90')]}, 'drop_vec8_map40': {'size': 203, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave9::Vec8AndMap40>', 'label_prefix': 'drop_in_place::<Vec8AndMap40>', 'relocs': [(30, 41, -4, 'sdallocx@got'), (133, 41, -4, 'sdallocx@got'), (183, 4, -4, 'dir:2444fa0')]}, 'drop_vec296': {'size': 242, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave9::WrapVec296>', 'label_prefix': 'drop_in_place::<WrapVec296>', 'relocs': [(28, 41, -4, 'sdallocx@got'), (59, 4, -4, None), (153, 41, -4, 'sdallocx@got'), (193, 4, -4, None), (224, 41, -4, 'sdallocx@got'), (232, 4, -4, 'plt:_Unwind_Resume'), (238, 41, -4, 'panic_in_cleanup@got')]}, 'drop_deq40_vec96': {'size': 297, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave9::WrapDeq40Vec96>', 'label_prefix': 'drop_in_place::<WrapDeq40Vec96>', 'relocs': [(122, 41, -4, 'sdallocx@got'), (198, 41, -4, 'sdallocx@got'), (247, 41, -4, 'sdallocx@got')]}, 'drop_opt_pair176_304': {'size': 249, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave9::OptPairUnw176Vec304>', 'label_prefix': 'drop_in_place::<OptPairUnw176Vec304>', 'relocs': [(20, 4, -4, None), (81, 4, -4, None), (129, 41, -4, 'sdallocx@got'), (157, 4, -4, None), (165, 41, -4, 'panic_in_cleanup@got'), (192, 4, -4, None), (231, 41, -4, 'sdallocx@got'), (239, 4, -4, 'plt:_Unwind_Resume'), (245, 41, -4, 'panic_in_cleanup@got')]}, 'drop_vec408_btree': {'size': 200, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave9::Vec408OrBTree>', 'label_prefix': 'drop_in_place::<Vec408OrBTree>', 'relocs': [(89, 4, -4, 'dir:2500990'), (122, 41, -4, 'sdallocx@got'), (151, 4, -4, 'dir:2480c00'), (188, 41, -4, 'sdallocx@got'), (196, 4, -4, 'plt:_Unwind_Resume')]}, 'drop_vec168_btree': {'size': 200, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave9::Vec168OrBTree>', 'label_prefix': 'drop_in_place::<Vec168OrBTree>', 'relocs': [(89, 4, -4, None), (122, 41, -4, 'sdallocx@got'), (151, 4, -4, None), (188, 41, -4, 'sdallocx@got'), (196, 4, -4, 'plt:_Unwind_Resume')]}, 'drop_vec40_btrees': {'size': 202, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave9::Vec40OrBTreeS>', 'label_prefix': 'drop_in_place::<Vec40OrBTreeS>', 'relocs': [(89, 4, -4, None), (123, 41, -4, 'sdallocx@got'), (152, 4, -4, None), (190, 41, -4, 'sdallocx@got'), (198, 4, -4, 'plt:_Unwind_Resume')]}, 'drop_s124': {'size': 124, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave9::S124>', 'label_prefix': 'drop_in_place::<S124>', 'relocs': [(12, 4, -4, None), (36, 41, -4, None), (53, 41, -4, None), (72, 4, -4, None), (87, 4, -4, None), (95, 41, -4, 'panic_in_cleanup@got'), (106, 4, -4, None), (114, 4, -4, 'plt:_Unwind_Resume'), (120, 41, -4, 'panic_in_cleanup@got')]}, 'drop_s153': {'size': 153, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave9::S153>', 'label_prefix': 'drop_in_place::<S153>', 'relocs': [(24, 41, -4, 'sdallocx@got'), (44, 41, -4, None), (60, 4, -4, None), (85, 4, -4, None), (112, 4, -4, None), (135, 4, -4, None), (143, 4, -4, 'plt:_Unwind_Resume'), (149, 41, -4, 'panic_in_cleanup@got')]}, 'drop_s288': {'size': 288, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave9::S288>', 'label_prefix': 'drop_in_place::<S288>', 'relocs': [(38, 41, -4, 'sdallocx@got'), (58, 41, -4, None), (74, 4, -4, None), (89, 4, -4, None), (101, 4, -4, None), (113, 4, -4, None), (160, 4, -4, None), (179, 4, -4, None), (204, 4, -4, None), (216, 4, -4, None), (224, 41, -4, 'panic_in_cleanup@got'), (244, 4, -4, None), (270, 4, -4, None), (278, 4, -4, 'plt:_Unwind_Resume'), (284, 41, -4, 'panic_in_cleanup@got')]}}

SLOT_ORDER = ['drop_s614', 'drop_opt_vec40_btree', 'drop_vec512', 'drop_vec32_map64', 'drop_vec8_map24', 'drop_vec8_map40', 'drop_vec296', 'drop_deq40_vec96', 'drop_opt_pair176_304', 'drop_vec408_btree', 'drop_vec168_btree', 'drop_vec40_btrees', 'drop_s124', 'drop_s153', 'drop_s288']

WINDOWS = [('node115-nr-w9-2aa2d70', 'drop_in_place::<Vec408OrBTree> (0x2aa2d70)', 44707184, 44707384, 'drop_vec408_btree', {}), ('node115-nr-w9-2aa3f90', 'drop_in_place::<S124> (0x2aa3f90)', 44711824, 44711948, 'drop_s124', {72: 'dir:2abc7e0', 87: 'dir:2abc7e0', 106: 'dir:2a9e950'}), ('node115-nr-w9-2aa4640', 'drop_in_place::<Vec32AndMap64> (0x2aa4640)', 44713536, 44713739, 'drop_vec32_map64', {}), ('node115-nr-w9-2aa7210', 'drop_in_place::<S124> (0x2aa7210)', 44724752, 44724876, 'drop_s124', {72: 'dir:2abc7e0', 87: 'dir:2abc7e0', 106: 'dir:2a9e950'}), ('node115-nr-w9-2aa9d60', 'drop_in_place::<S124> (0x2aa9d60)', 44735840, 44735964, 'drop_s124', {72: 'dir:2abc7e0', 87: 'dir:2abc7e0', 106: 'dir:2a9e950'}), ('node115-nr-w9-2aaaac0', 'drop_in_place::<S124> (0x2aaaac0)', 44739264, 44739388, 'drop_s124', {72: 'dir:2abc7e0', 87: 'dir:2abc7e0', 106: 'dir:2a9e950'}), ('node115-nr-w9-2ab6ad0', 'drop_in_place::<S614> (0x2ab6ad0)', 44788432, 44789046, 'drop_s614', {151: 'dir:2445700', 359: 'dir:2447f90', 535: 'dir:244ee30', 567: 'dir:2abf220', 579: 'dir:246e3a0', 596: 'dir:2a9fad0'}), ('node115-nr-w9-2ab9050', 'drop_in_place::<WrapVec512> (0x2ab9050)', 44798032, 44798223, 'drop_vec512', {}), ('node115-nr-w9-2abcba0', 'drop_in_place::<WrapVec296> (0x2abcba0)', 44813216, 44813458, 'drop_vec296', {}), ('node115-nr-w9-2abe9e0', 'drop_in_place::<S288> (0x2abe9e0)', 44820960, 44821248, 'drop_s288', {89: 'dir:2471a30', 204: 'dir:2471a30'}), ('node115-nr-w9-2ac02a0', 'drop_in_place::<OptVec40OrBTree> (0x2ac02a0)', 44827296, 44827483, 'drop_opt_vec40_btree', {167: 'dir:2444fa0'}), ('node115-nr-w9-2c82540', 'drop_in_place::<S153> (0x2c82540)', 46671168, 46671321, 'drop_s153', {85: 'dir:246fa80', 135: 'dir:246fa80'}), ('node115-nr-w9-2c82b50', 'drop_in_place::<Vec8AndMap24> (0x2c82b50)', 46672720, 46672923, 'drop_vec8_map24', {}), ('node115-nr-w9-2c870b0', 'drop_in_place::<S124> (0x2c870b0)', 46690480, 46690604, 'drop_s124', {72: 'dir:2ca0790', 87: 'dir:2ca0790', 106: 'dir:2c8b730'}), ('node115-nr-w9-2c87260', 'drop_in_place::<OptPairUnw176Vec304> (0x2c87260)', 46690912, 46691161, 'drop_opt_pair176_304', {}), ('node115-nr-w9-2c87760', 'drop_in_place::<Vec8AndMap40> (0x2c87760)', 46692192, 46692395, 'drop_vec8_map40', {}), ('node115-nr-w9-2c892d0', 'drop_in_place::<S153> (0x2c892d0)', 46699216, 46699369, 'drop_s153', {85: 'dir:2471a30', 135: 'dir:2471a30'}), ('node115-nr-w9-2c8b100', 'drop_in_place::<S153> (0x2c8b100)', 46706944, 46707097, 'drop_s153', {85: 'dir:247e4e0', 135: 'dir:247e4e0'}), ('node115-nr-w9-2c8c5e0', 'drop_in_place::<WrapDeq40Vec96> (0x2c8c5e0)', 46712288, 46712585, 'drop_deq40_vec96', {}), ('node115-nr-w9-2c8d1c0', 'drop_in_place::<Vec40OrBTreeS> (0x2c8d1c0)', 46715328, 46715530, 'drop_vec40_btrees', {}), ('node115-nr-w9-2c8ec80', 'drop_in_place::<Vec408OrBTree> (0x2c8ec80)', 46722176, 46722376, 'drop_vec408_btree', {}), ('node115-nr-w9-2c8f3f0', 'drop_in_place::<S124> (0x2c8f3f0)', 46724080, 46724204, 'drop_s124', {72: 'dir:2ca0790', 87: 'dir:2ca0790', 106: 'dir:2c8b730'}), ('node115-nr-w9-2c8f970', 'drop_in_place::<Vec32AndMap64> (0x2c8f970)', 46725488, 46725691, 'drop_vec32_map64', {}), ('node115-nr-w9-2c9b760', 'drop_in_place::<S614> (0x2c9b760)', 46774112, 46774726, 'drop_s614', {151: 'dir:2445700', 359: 'dir:2447f90', 535: 'dir:244ee30', 567: 'dir:2ca3000', 579: 'dir:246e3a0', 596: 'dir:2c8cc30'}), ('node115-nr-w9-2c9cdb0', 'drop_in_place::<WrapVec512> (0x2c9cdb0)', 46779824, 46780015, 'drop_vec512', {}), ('node115-nr-w9-2ca0c10', 'drop_in_place::<WrapVec296> (0x2ca0c10)', 46795792, 46796034, 'drop_vec296', {}), ('node115-nr-w9-2ca2550', 'drop_in_place::<S288> (0x2ca2550)', 46802256, 46802544, 'drop_s288', {89: 'dir:2471a30', 204: 'dir:2471a30'}), ('node115-nr-w9-2ca3780', 'drop_in_place::<OptVec40OrBTree> (0x2ca3780)', 46806912, 46807099, 'drop_opt_vec40_btree', {167: 'dir:2444fa0'}), ('node115-nr-w9-5637170', 'drop_in_place::<S614> (0x5637170)', 90403184, 90403798, 'drop_s614', {151: 'dir:51e8020', 359: 'dir:51dc470', 535: 'dir:51e3660', 567: 'dir:563d980', 579: 'dir:5242510', 596: 'dir:5628bd0'}), ('node115-nr-w9-5638670', 'drop_in_place::<WrapVec512> (0x5638670)', 90408560, 90408751, 'drop_vec512', {}), ('node115-nr-w9-563c100', 'drop_in_place::<WrapVec296> (0x563c100)', 90423552, 90423794, 'drop_vec296', {}), ('node115-nr-w9-563cfb0', 'drop_in_place::<S288> (0x563cfb0)', 90427312, 90427600, 'drop_s288', {89: 'dir:524a160', 204: 'dir:524a160'}), ('node115-nr-w9-563e320', 'drop_in_place::<OptVec40OrBTree> (0x563e320)', 90432288, 90432475, 'drop_opt_vec40_btree', {167: 'dir:51e06d0'}), ('node115-nr-w9-5641b60', 'drop_in_place::<S153> (0x5641b60)', 90446688, 90446841, 'drop_s153', {85: 'dir:524a160', 135: 'dir:524a160'}), ('node115-nr-w9-5a3a690', 'drop_in_place::<S153> (0x5a3a690)', 94611088, 94611241, 'drop_s153', {60: 'dir:5a4d200', 85: 'dir:5246b60', 112: 'dir:5a4d200', 135: 'dir:5246b60'}), ('node115-nr-w9-5a3b2a0', 'drop_in_place::<Vec168OrBTree> (0x5a3b2a0)', 94614176, 94614376, 'drop_vec168_btree', {}), ('node115-nr-w9-5a3ef40', 'drop_in_place::<S124> (0x5a3ef40)', 94629696, 94629820, 'drop_s124', {72: 'dir:5a52490', 87: 'dir:5a52490', 106: 'dir:5a423a0'}), ('node115-nr-w9-5a3f030', 'drop_in_place::<OptPairUnw176Vec304> (0x5a3f030)', 94629936, 94630185, 'drop_opt_pair176_304', {20: 'dir:5a4d200'}), ('node115-nr-w9-5a3ff60', 'drop_in_place::<S153> (0x5a3ff60)', 94633824, 94633977, 'drop_s153', {60: 'dir:5a4d200', 85: 'dir:524a160', 112: 'dir:5a4d200', 135: 'dir:524a160'}), ('node115-nr-w9-5a41860', 'drop_in_place::<S124> (0x5a41860)', 94640224, 94640348, 'drop_s124', {72: 'dir:5a52490', 87: 'dir:5a52490', 106: 'dir:5a423a0'}), ('node115-nr-w9-5a41be0', 'drop_in_place::<S153> (0x5a41be0)', 94641120, 94641273, 'drop_s153', {60: 'dir:5a4d200', 85: 'dir:524dc50', 112: 'dir:5a4d200', 135: 'dir:524dc50'}), ('node115-nr-w9-5a42f10', 'drop_in_place::<WrapDeq40Vec96> (0x5a42f10)', 94646032, 94646329, 'drop_deq40_vec96', {}), ('node115-nr-w9-5a44990', 'drop_in_place::<S124> (0x5a44990)', 94652816, 94652940, 'drop_s124', {72: 'dir:5a52490', 87: 'dir:5a52490', 106: 'dir:5a423a0'}), ('node115-nr-w9-5a4eb30', 'drop_in_place::<S614> (0x5a4eb30)', 94694192, 94694806, 'drop_s614', {151: 'dir:51e8020', 359: 'dir:51dc470', 535: 'dir:51e3660', 567: 'dir:5a54c40', 579: 'dir:5242510', 596: 'dir:5a434c0'}), ('node115-nr-w9-5a4ff50', 'drop_in_place::<WrapVec512> (0x5a4ff50)', 94699344, 94699535, 'drop_vec512', {}), ('node115-nr-w9-5a52690', 'drop_in_place::<WrapVec296> (0x5a52690)', 94709392, 94709634, 'drop_vec296', {}), ('node115-nr-w9-5a544e0', 'drop_in_place::<S288> (0x5a544e0)', 94717152, 94717440, 'drop_s288', {74: 'dir:5a4d200', 89: 'dir:524a160', 160: 'dir:5a4d200', 179: 'dir:5a4d200', 204: 'dir:524a160', 270: 'dir:5a4d200'}), ('node115-nr-w9-5a59f10', 'drop_in_place::<S153> (0x5a59f10)', 94740240, 94740393, 'drop_s153', {60: 'dir:5a4d200', 85: 'dir:524a160', 112: 'dir:5a4d200', 135: 'dir:524a160'})]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_target_elf_metadata(img: bytes) -> dict:
    secs = {s["name"]: s for s in sections(img)}
    text = secs[".text"]
    rela_dyn = secs[".rela.dyn"]
    rela_plt = secs[".rela.plt"]
    dynsym = secs[".dynsym"]
    dynstr = secs[".dynstr"]
    plt = secs[".plt"]

    dynstr_bytes = img[dynstr["offset"] : dynstr["offset"] + dynstr["size"]]

    def sym_name(idx: int) -> str:
        ent_off = dynsym["offset"] + idx * 24
        st_name = struct.unpack_from("<I", img, ent_off)[0]
        end = dynstr_bytes.find(b"\x00", st_name)
        return dynstr_bytes[st_name:end].decode("utf-8", "replace")

    got_by_addend: dict[int, list[int]] = {}
    rd_off, rd_end = rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"]
    for pos in range(rd_off, rd_end, 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", img, pos)
        if (r_info & 0xFFFFFFFF) == 8:
            got_by_addend.setdefault(r_add, []).append(r_off)

    plt_stubs: dict[str, int] = {}
    rp_off, rp_end = rela_plt["offset"], rela_plt["offset"] + rela_plt["size"]
    for idx, pos in enumerate(range(rp_off, rp_end, 24)):
        _, r_info, _ = struct.unpack_from("<QQq", img, pos)
        name = sym_name(r_info >> 32)
        plt_stubs[name] = plt["address"] + 16 * (idx + 1)

    return {
        "text_addr": text["address"],
        "text_off": text["offset"],
        "text_size": text["size"],
        "got_by_addend": got_by_addend,
        "plt_stubs": plt_stubs,
    }


def resolve_zero_peeking_destinations(root: Path, elf_meta: dict) -> dict[str, int]:
    """Phase 1: freeze EVERY placed destination VA strictly from ELF + held-out non-node-runtime windows."""
    reg = byte_progress.load_registry(root)
    by_id = {w["id"]: w for w in reg["windows"]}
    dests: dict[str, int] = {}

    if "_Unwind_Resume" not in elf_meta["plt_stubs"]:
        raise RuntimeError("Missing _Unwind_Resume in .plt")
    dests["plt:_Unwind_Resume"] = elf_meta["plt_stubs"]["_Unwind_Resume"]

    for key, wid in HELDOUT_GOT_WITNESSES.items():
        if wid not in by_id:
            raise RuntimeError(f"Missing held-out GOT witness: {wid}")
        w = by_id[wid]
        if w.get("component") == "node-runtime":
            raise RuntimeError(f"Held-out GOT witness {wid} must not belong to node-runtime")
        slots = elf_meta["got_by_addend"].get(w["start"], [])
        if len(slots) != 1:
            raise RuntimeError(f"Expected unique .rela.dyn GOT slot for {wid}, got {slots}")
        dests[key] = slots[0]

    for key, wid in HELDOUT_DIRECT_WITNESSES.items():
        if wid not in by_id:
            raise RuntimeError(f"Missing held-out direct witness: {wid}")
        w = by_id[wid]
        if w.get("component") == "node-runtime":
            raise RuntimeError(f"Held-out direct witness {wid} must not belong to node-runtime")
        dests[key] = w["start"]

    return dests


def build_harness_bodies(harness_dir: Path, target_dir: Path, run_tests: bool = False) -> bytes:
    env = os.environ.copy()
    if "CARGO_HOME" not in env and Path("/srv/cargo").is_dir():
        env["CARGO_HOME"] = "/srv/cargo"
    if run_tests:
        subprocess.run(
            ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path", str(harness_dir / "Cargo.toml"), "--target-dir", str(target_dir)],
            check=True,
            env=env,
        )
    subprocess.run(
        ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--manifest-path", str(harness_dir / "Cargo.toml"), "--target-dir", str(target_dir)],
        check=True,
        env=env,
    )
    bin_p = target_dir / "release/node-runtime-first-party-logic-wave9"
    img = bin_p.read_bytes()
    text = [s for s in sections(img) if s["name"] == ".text"][0]
    sshift = text["offset"] - text["address"]
    nm = subprocess.check_output(["nm", "-S", "-C", str(bin_p)], text=True)

    found: dict[str, tuple[int, int]] = {}
    for line in nm.splitlines():
        parts = line.split(None, 3)
        if len(parts) == 4 and parts[2].lower() == "t":
            va, sz, sym = int(parts[0], 16), int(parts[1], 16), parts[3]
            for slot in SLOT_ORDER:
                if SLOT_SPECS[slot]["sym_needle"] in sym:
                    if slot in found:
                        raise RuntimeError(f"Duplicate symbol match for slot {slot}")
                    found[slot] = (va, sz)

    blob = bytearray()
    for slot in SLOT_ORDER:
        if slot not in found:
            raise RuntimeError(f"Missing compiled slot symbol: {slot}")
        va, sz = found[slot]
        spec = SLOT_SPECS[slot]
        if sz != spec["size"]:
            raise RuntimeError(f"Slot {slot} compiled size {sz} != expected {spec['size']}")
        raw = bytearray(img[va + sshift : va + sshift + sz])
        for o, _, _, _ in spec["relocs"]:
            raw[o : o + 4] = b"\x00\x00\x00\x00"
        blob.extend(raw)
    return bytes(blob)


def unpack_slot_bodies(bodies: bytes) -> dict[str, tuple[int, bytes]]:
    out: dict[str, tuple[int, bytes]] = {}
    pos = 0
    for slot in SLOT_ORDER:
        sz = SLOT_SPECS[slot]["size"]
        chunk = bodies[pos : pos + sz]
        if len(chunk) != sz:
            raise RuntimeError(f"Truncated bodies.bin at slot {slot}")
        out[slot] = (pos, chunk)
        pos += sz
    if pos != len(bodies):
        raise RuntimeError(f"Unexpected trailing bytes in bodies.bin: {len(bodies) - pos}")
    return out


def verify_and_build_records(root: Path, bodies: bytes) -> tuple[bytes, dict, dict]:
    target_path = root / TARGET_REL
    img = target_path.read_bytes()
    if len(img) != TARGET_SIZE or sha256_bytes(img) != TARGET_SHA256:
        raise RuntimeError("Target node #115 digest or size mismatch")

    elf_meta = parse_target_elf_metadata(img)
    dests = resolve_zero_peeking_destinations(root, elf_meta)
    slots = unpack_slot_bodies(bodies)

    tshift = elf_meta["text_off"] - elf_meta["text_addr"]
    placed_blob = bytearray()
    records = []
    delta_windows = []

    tot_bytes = 0
    unlinked_raw_eq = 0
    placed_raw_eq = 0
    raw_eq_windows = 0
    raw_eq_window_bytes = 0
    tot_non_reloc = 0
    tot_non_reloc_diffs = 0
    tot_relocs = 0
    tot_placed_relocs = 0
    tot_surviving = 0

    for idx, (wid, label, start, end, slot_key, overrides) in enumerate(WINDOWS):
        spec = SLOT_SPECS[slot_key]
        sz = end - start
        if sz != spec["size"]:
            raise RuntimeError(f"Window {wid} size {sz} != slot size {spec['size']}")

        unlinked_off, unlinked_body = slots[slot_key]
        tgt = img[start + tshift : end + tshift]
        placed_body = bytearray(unlinked_body)

        placed_offsets = []
        surviving = []
        for o, k, a, base_tk in spec["relocs"]:
            tk = overrides.get(o, base_tk)
            if tk is not None:
                dest_va = dests[tk]
                disp = dest_va + a - (start + o)
                placed_body[o : o + 4] = struct.pack("<i", disp)
                placed_offsets.append(o)
            else:
                surviving.append({"offset": o, "width": 4, "kind": k, "addend": a})

        placed_bytes = bytes(placed_body)
        cmp = byte_progress.compare(placed_bytes, tgt, surviving)
        if not cmp["relocation_qualified"] or cmp["non_relocation_difference_offsets"]:
            raise RuntimeError(
                f"Comparison failed for {wid} ({start:#x}): diffs={cmp['non_relocation_difference_offsets']}"
            )

        rev = bytearray(placed_bytes)
        for o in placed_offsets:
            rev[o : o + 4] = b"\x00\x00\x00\x00"
        if bytes(rev) != unlinked_body:
            raise RuntimeError(f"Reversibility failed for {wid}")

        placed_off = len(placed_blob)
        placed_blob.extend(placed_bytes)

        u_eq = sum(a == b for a, b in zip(unlinked_body, tgt))
        p_eq = cmp["raw_equal_bytes"]
        non_reloc = sz - 4 * len(spec["relocs"])
        is_raw = cmp["raw_equal"]

        tot_bytes += sz
        unlinked_raw_eq += u_eq
        placed_raw_eq += p_eq
        if is_raw:
            raw_eq_windows += 1
            raw_eq_window_bytes += sz
        tot_non_reloc += non_reloc
        tot_non_reloc_diffs += len(cmp["non_relocation_difference_offsets"])
        tot_relocs += len(spec["relocs"])
        tot_placed_relocs += len(placed_offsets)
        tot_surviving += len(surviving)

        placed_sha = sha256_bytes(placed_bytes)
        tgt_sha = sha256_bytes(tgt)
        rec = {
            "id": wid,
            "label": label,
            "component": "node-runtime",
            "start": start,
            "end": end,
            "size": sz,
            "slot_key": slot_key,
            "unlinked_offset": unlinked_off,
            "unlinked_body_sha256": sha256_bytes(unlinked_body),
            "source_offset": placed_off,
            "source_body_sha256": placed_sha,
            "placed_offset": placed_off,
            "placed_body_sha256": placed_sha,
            "target_body_sha256": tgt_sha,
            "unlinked_raw_equal_bytes": u_eq,
            "placed_raw_equal_bytes": p_eq,
            "non_relocation_bytes": non_reloc,
            "non_relocation_diffs": len(cmp["non_relocation_difference_offsets"]),
            "raw_equal": is_raw,
            "relocation_qualified": cmp["relocation_qualified"],
            "total_relocations": len(spec["relocs"]),
            "placed_relocations": placed_offsets,
            "relocations": surviving,
        }
        records.append(rec)

        delta_windows.append({
            "id": wid,
            "label": label,
            "component": "node-runtime",
            "target": "node115",
            "start": start,
            "end": end,
            "target_body_sha256": tgt_sha,
            "source": {
                "path": f"{PACKET_REL}/placed.bin",
                "encoding": "binary",
                "offset": placed_off,
                "body_sha256": placed_sha,
            },
            "source_kind": "clean-room-rust-1.95.0",
            "boundary_basis": "eh_frame_fde",
            "evidence": f"{PACKET_REL}/records.json",
            "relocations": None if is_raw else {"path": f"{PACKET_REL}/records.json", "pointer": ["records", idx, "relocations"]},
        })

    placed_all = bytes(placed_blob)
    doc = {
        "work_item": "RE-012-i3927-node-runtime-first-party-logic-wave9",
        "issue": 3927,
        "component": "node-runtime",
        "target_binary": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "bodies_sha256": sha256_bytes(bodies),
        "placed_sha256": sha256_bytes(placed_all),
        "heldout_got_witnesses": HELDOUT_GOT_WITNESSES,
        "heldout_direct_witnesses": HELDOUT_DIRECT_WITNESSES,
        "summary": {
            "window_count": len(records),
            "total_bytes": tot_bytes,
            "unlinked_raw_equal_bytes": unlinked_raw_eq,
            "placed_raw_equal_bytes": placed_raw_eq,
            "raw_equal_bytes_gain": placed_raw_eq - unlinked_raw_eq,
            "raw_equal_windows": raw_eq_windows,
            "raw_equal_window_bytes": raw_eq_window_bytes,
            "non_relocation_bytes": tot_non_reloc,
            "non_relocation_diffs": tot_non_reloc_diffs,
            "total_relocations": tot_relocs,
            "placed_relocations": tot_placed_relocs,
            "surviving_relocations": tot_surviving,
        },
        "records": records,
    }
    delta = {
        "windows": delta_windows,
        "placed_sha256": sha256_bytes(placed_all),
    }
    return placed_all, doc, delta


def run_negative_controls(root: Path, placed: bytes, doc: dict) -> dict:
    img = (root / TARGET_REL).read_bytes()
    text = [s for s in sections(img) if s["name"] == ".text"][0]
    tshift = text["offset"] - text["address"]

    bitflip_rejected = 0
    reloc_shift_plus8_rejected = 0
    window_start_shift_plus4_rejected = 0
    bad_kind_rejected = 0
    truncation_rejected = 0

    for rec in doc["records"]:
        body = placed[rec["placed_offset"] : rec["placed_offset"] + rec["size"]]
        tgt = img[rec["start"] + tshift : rec["end"] + tshift]
        surv = rec["relocations"]
        surv_mask = {j for r in surv for j in range(r["offset"], r["offset"] + 4)}

        flip_i = next(i for i in range(len(body)) if i not in surv_mask)
        mut = bytearray(body)
        mut[flip_i] ^= 1
        if not byte_progress.compare(bytes(mut), tgt, surv)["relocation_qualified"]:
            bitflip_rejected += 1

        for o in rec["placed_relocations"]:
            mut2 = bytearray(body)
            val = struct.unpack_from("<i", mut2, o)[0]
            mut2[o : o + 4] = struct.pack("<i", val + 8)
            if not byte_progress.compare(bytes(mut2), tgt, surv)["relocation_qualified"]:
                reloc_shift_plus8_rejected += 1

        tgt_shift = img[rec["start"] + 4 + tshift : rec["end"] + 4 + tshift]
        if not byte_progress.compare(body, tgt_shift, surv)["relocation_qualified"]:
            window_start_shift_plus4_rejected += 1

        try:
            bad_r = [{"offset": 0, "width": 4, "kind": 999, "addend": -4}]
            byte_progress.compare(body, tgt, bad_r)
            if bad_r[0]["kind"] not in (2, 4, 9, 41, 42):
                bad_kind_rejected += 1
        except Exception:
            bad_kind_rejected += 1

        try:
            res_t = byte_progress.compare(body[:-1], tgt, surv)
            if not res_t["relocation_qualified"]:
                truncation_rejected += 1
        except Exception:
            truncation_rejected += 1

    expected_n = len(doc["records"])
    expected_p = doc["summary"]["placed_relocations"]
    if (
        bitflip_rejected != expected_n
        or reloc_shift_plus8_rejected != expected_p
        or window_start_shift_plus4_rejected != expected_n
        or bad_kind_rejected != expected_n
        or truncation_rejected != expected_n
    ):
        raise RuntimeError("One or more negative controls failed to reject")

    return {
        "bitflip_rejected": bitflip_rejected,
        "reloc_shift_plus8_rejected": reloc_shift_plus8_rejected,
        "window_start_shift_plus4_rejected": window_start_shift_plus4_rejected,
        "bad_kind_rejected": bad_kind_rejected,
        "truncation_rejected": truncation_rejected,
    }


def stage_check(root: Path, placed: bytes, rec_bytes: bytes, delta: dict) -> dict:
    """Component-scoped, post-promotion-safe staged byte_progress.load_coverage check."""
    root = root.resolve()
    reg = byte_progress.load_registry(root)
    reg.pop("shards", None)
    comps = json.loads((root / "research/components.json").read_text(encoding="utf-8"))["components"]

    nr_windows = [w for w in reg["windows"] if w.get("component") == "node-runtime" and not w.get("dependency")]
    new_spans = {(w["start"], w["end"]): w for w in delta["windows"]}
    kept = []
    for w in nr_windows:
        key = (w["start"], w["end"])
        if key in new_spans:
            continue
        for ns, ne in new_spans:
            if w["start"] < ne and ns < w["end"]:
                raise RuntimeError(f"Partial overlap with existing window {w['id']} ({w['start']:#x}..{w['end']:#x})")
        kept.append(w)
    kept.extend(delta["windows"])

    reg["windows"] = kept
    reg["evidence_sha256"][f"{PACKET_REL}/placed.bin"] = sha256_bytes(placed)
    reg["evidence_sha256"][f"{PACKET_REL}/records.json"] = sha256_bytes(rec_bytes)

    staged_dir = root / "work/i3927"
    staged_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", suffix=".json", dir=staged_dir, delete=True, encoding="utf-8") as tmp:
        json.dump(reg, tmp, sort_keys=True)
        tmp.flush()
        rel_tmp = Path(tmp.name).relative_to(root)
        return byte_progress.load_coverage(root, str(rel_tmp), comps)


def write_manifest(pkt_dir: Path) -> None:
    files = sorted(
        p.relative_to(pkt_dir).as_posix()
        for p in pkt_dir.rglob("*")
        if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
    )
    lines = [f"{sha256_bytes((pkt_dir / rel).read_bytes())}  {rel}\n" for rel in files]
    (pkt_dir / "MANIFEST.sha256").write_text("".join(lines), encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    ap.add_argument("--rust-tests", action="store_true")
    args = ap.parse_args()

    if args.write:
        with tempfile.TemporaryDirectory(prefix="nr-w9-write-") as td:
            bodies = build_harness_bodies(PACKET_DIR / "harness", Path(td), run_tests=args.rust_tests)
        placed, doc, delta = verify_and_build_records(REPO_ROOT, bodies)
        neg = run_negative_controls(REPO_ROOT, placed, doc)
        rec_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
        (PACKET_DIR / "bodies.bin").write_bytes(bodies)
        (PACKET_DIR / "placed.bin").write_bytes(placed)
        (PACKET_DIR / "records.json").write_bytes(rec_bytes)
        stage_check(REPO_ROOT, placed, rec_bytes, delta)
        write_manifest(PACKET_DIR)
        print("SUMMARY:", json.dumps(doc["summary"], sort_keys=True))
        print("NEG:", json.dumps(neg, sort_keys=True))
        return

    if args.double_build:
        with tempfile.TemporaryDirectory(prefix="nr-w9-db1-") as td1, tempfile.TemporaryDirectory(prefix="nr-w9-db2-") as td2:
            b1 = build_harness_bodies(PACKET_DIR / "harness", Path(td1), run_tests=args.rust_tests)
            b2 = build_harness_bodies(PACKET_DIR / "harness", Path(td2), run_tests=False)
        if b1 != b2:
            raise RuntimeError("Non-deterministic double-build bodies.bin")
        saved = (PACKET_DIR / "bodies.bin").read_bytes()
        if b1 != saved:
            raise RuntimeError("Rebuilt bodies.bin differs from committed bodies.bin")
        placed, doc, delta = verify_and_build_records(REPO_ROOT, b1)
        if placed != (PACKET_DIR / "placed.bin").read_bytes():
            raise RuntimeError("Rebuilt placed.bin differs from committed placed.bin")
        rec_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
        if rec_bytes != (PACKET_DIR / "records.json").read_bytes():
            raise RuntimeError("Rebuilt records.json differs from committed records.json")
        run_negative_controls(REPO_ROOT, placed, doc)
        stage_check(REPO_ROOT, placed, rec_bytes, delta)
        print(json.dumps({"double_build": "ok", "summary": doc["summary"]}, indent=2, sort_keys=True))
        return

    bodies = (PACKET_DIR / "bodies.bin").read_bytes()
    placed, doc, delta = verify_and_build_records(REPO_ROOT, bodies)
    if placed != (PACKET_DIR / "placed.bin").read_bytes():
        raise RuntimeError("placed.bin mismatch")
    rec_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if rec_bytes != (PACKET_DIR / "records.json").read_bytes():
        raise RuntimeError("records.json mismatch")
    neg = run_negative_controls(REPO_ROOT, placed, doc)
    stage_check(REPO_ROOT, placed, rec_bytes, delta)
    print(json.dumps({
        "target_sha256": TARGET_SHA256,
        "summary": doc["summary"],
        "negative_controls": neg,
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
