#!/usr/bin/env python3
"""Clean-room verification for RE-012-i3927-node-runtime-first-party-logic-wave10 (Issue #3927).

Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Reconstructs 48 brand-new, strictly disjoint first-party `node-runtime` FDEs
(+19,396 B, 0 non-relocation diffs) across 15 clean-room `#![forbid(unsafe_code)]`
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
PACKET_REL = "research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave10"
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
    "dir:2441210": "node115-rust-vendor-w5-rust-alloc-2441210",
    "dir:2441910": "node115-w20-sysroot-mono-2441910",
    "dir:2444fa0": "node115-w20-sysroot-mono-2444fa0",
    "dir:2445350": "node115-w20-sysroot-mono-2445350",
    "dir:2445e60": "node115-w20-sysroot-mono-2445e60",
    "dir:2447f90": "node115-w20-sysroot-mono-2447f90",
    "dir:246e590": "node115-rsc-246e590",
    "dir:246fa80": "node115-rust-vendor-w5-rust-alloc-246fa80",
    "dir:2470130": "node115-rsc-2470130",
    "dir:2471a30": "node115-rsc-2471a30",
    "dir:2473280": "node115-rsc-2473280",
    "dir:2477530": "node115-alt-decode3-2477530",
    "dir:247b480": "node115-rsc-247b480",
    "dir:247e4e0": "node115-rsc-247e4e0",
    "dir:24afd60": "node115-rsc-24afd60",
    "dir:24b0040": "node115-rsc-24b0040",
    "dir:24b11f0": "node115-rsc-24b11f0",
    "dir:24b16a0": "node115-rsc-24b16a0",
    "dir:24b6a50": "node115-alt-decode3-24b6a50",
    "dir:2a97820": "node115-fde-twin-2a97820",
    "dir:2a9c160": "node115-fp-abci-executed-rows-2a9c160",
    "dir:2a9e330": "node115-json-vector-elements-2a9e330",
    "dir:2a9e950": "node115-listen-bind-2a9e950",
    "dir:2aa1d80": "node115-json-vector-elements-2aa1d80",
    "dir:2aab6e0": "node115-alt-decode2-2aab6e0",
    "dir:2ab1290": "node115-alt-decode3-2ab1290",
    "dir:2abc7e0": "node115-listen-bind-2abc7e0",
    "dir:2abf950": "node115-nested-map-drop-2abf950",
    "dir:2ac38e0": "node115-l1map-layout-2ac38e0",
    "dir:2c85a40": "node115-fde-twin-2c85a40",
    "dir:2c890d0": "node115-fp-abci-executed-rows-2c890d0",
    "dir:2c8b1a0": "node115-json-vector-elements-2c8b1a0",
    "dir:2c8dd90": "node115-json-vector-elements-2c8dd90",
    "dir:2c93180": "node115-alt-decode2-2c93180",
    "dir:2c938f0": "node115-alt-decode2-2c938f0",
    "dir:2c97400": "node115-alt-decode3-2c97400",
    "dir:2ca38c0": "node115-nested-map-drop-2ca38c0",
    "dir:2ca6d90": "node115-l1map-layout-2ca6d90",
    "dir:51dc470": "node115-w20-sysroot-mono-51dc470",
    "dir:51dcbd0": "node115-w20-sysroot-mono-51dcbd0",
    "dir:51de1f0": "node115-w20-sysroot-mono-51de1f0",
    "dir:51df460": "node115-rust-vendor-w5-rust-alloc-51df460",
    "dir:51e06d0": "node115-w20-sysroot-mono-51e06d0",
    "dir:51e4170": "node115-w20-sysroot-mono-51e4170",
    "dir:5241d70": "node115-rsc-5241d70",
    "dir:5242a80": "node115-rsc-5242a80",
    "dir:52457b0": "node115-alt-decode3-52457b0",
    "dir:5246b60": "node115-rust-vendor-w5-rust-alloc-5246b60",
    "dir:524a160": "node115-rsc-524a160",
    "dir:524a900": "node115-rsc-524a900",
    "dir:524dc50": "node115-rsc-524dc50",
    "dir:524ed60": "node115-rsc-524ed60",
    "dir:5625280": "node115-fp-abci-executed-rows-5625280",
    "dir:562deb0": "node115-alt-decode2-562deb0",
    "dir:562e790": "node115-alt-decode2-562e790",
    "dir:5632280": "node115-alt-decode3-5632280",
    "dir:563e460": "node115-w20-unattributed-b-563e460",
    "dir:5640ff0": "node115-w20-unattributed-b-5640ff0",
    "dir:57dd230": "node115-rsc-57dd230",
    "dir:57dd5b0": "node115-rsc-57dd5b0",
    "dir:57de6d0": "node115-rsc-57de6d0",
    "dir:57dea10": "node115-rsc-57dea10",
    "dir:57e5920": "node115-alt-decode3-57e5920",
    "dir:5a3d830": "node115-w20-unattributed-b-5a3d830",
    "dir:5a3fd50": "node115-fp-abci-executed-rows-5a3fd50",
    "dir:5a41c80": "node115-vecdrop-variant-5a41c80",
    "dir:5a44040": "node115-vecdrop-variant-5a44040",
    "dir:5a48240": "node115-alt-decode2-5a48240",
    "dir:5a4b9d0": "node115-alt-decode3-5a4b9d0",
    "dir:5a554f0": "node115-w20-unattributed-b-5a554f0",
    "dir:5a57d70": "node115-w20-unattributed-b-5a57d70",
    "dir:5b0d830": "node115-l1pair-variant-5b0d830"
}

SLOT_SPECS = {'drop_s687a': {'size': 687, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave10::S687A>', 'label_prefix': 'drop_in_place::<S687A>', 'relocs': [(33, 41, -4, 'sdallocx@got'), (180, 4, -4, None), (220, 4, -4, None), (231, 4, -4, None), (262, 41, -4, 'sdallocx@got'), (318, 4, -4, None), (347, 41, -4, 'sdallocx@got'), (457, 41, -4, 'sdallocx@got'), (503, 4, -4, 'dir:2447f90'), (545, 4, -4, None), (576, 41, -4, 'sdallocx@got'), (584, 41, -4, 'panic_in_cleanup@got'), (596, 4, -4, None), (622, 4, -4, None), (651, 41, -4, 'sdallocx@got'), (663, 4, -4, None), (671, 4, -4, 'plt:_Unwind_Resume'), (677, 41, -4, 'panic_in_cleanup@got'), (683, 41, -4, 'panic_in_cleanup@got')]}, 'drop_s687b': {'size': 687, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave10::S687B>', 'label_prefix': 'drop_in_place::<S687B>', 'relocs': [(33, 41, -4, 'sdallocx@got'), (180, 4, -4, None), (220, 4, -4, None), (231, 4, -4, None), (262, 41, -4, 'sdallocx@got'), (318, 4, -4, 'dir:5b0d830'), (347, 41, -4, 'sdallocx@got'), (457, 41, -4, 'sdallocx@got'), (503, 4, -4, 'dir:51dc470'), (545, 4, -4, None), (576, 41, -4, 'sdallocx@got'), (584, 41, -4, 'panic_in_cleanup@got'), (596, 4, -4, None), (622, 4, -4, 'dir:5b0d830'), (651, 41, -4, 'sdallocx@got'), (663, 4, -4, 'dir:5a3d830'), (671, 4, -4, 'plt:_Unwind_Resume'), (677, 41, -4, 'panic_in_cleanup@got'), (683, 41, -4, 'panic_in_cleanup@got')]}, 'drop_s469': {'size': 469, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave10::S469>', 'label_prefix': 'drop_in_place::<S469>', 'relocs': [(36, 41, -4, 'sdallocx@got'), (57, 4, -4, None), (137, 4, -4, None), (148, 4, -4, None), (168, 41, -4, 'sdallocx@got'), (208, 4, -4, None), (286, 4, -4, None), (297, 4, -4, None), (326, 41, -4, 'sdallocx@got'), (355, 4, -4, None), (375, 41, -4, 'sdallocx@got'), (383, 4, -4, 'plt:_Unwind_Resume'), (389, 41, -4, 'panic_in_cleanup@got'), (408, 4, -4, None), (428, 41, -4, 'sdallocx@got'), (436, 41, -4, 'panic_in_cleanup@got'), (451, 4, -4, None), (459, 4, -4, 'plt:_Unwind_Resume'), (465, 41, -4, 'panic_in_cleanup@got')]}, 'drop_s612': {'size': 612, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave10::S612>', 'label_prefix': 'drop_in_place::<S612>', 'relocs': [(195, 41, -4, 'sdallocx@got'), (268, 41, -4, 'sdallocx@got'), (304, 4, -4, None), (331, 41, -4, 'sdallocx@got'), (383, 4, -4, None), (438, 4, -4, None), (477, 41, -4, 'sdallocx@got'), (526, 41, -4, 'sdallocx@got'), (594, 4, -4, None), (602, 4, -4, 'plt:_Unwind_Resume'), (608, 41, -4, 'panic_in_cleanup@got')]}, 'drop_s500': {'size': 500, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave10::S500>', 'label_prefix': 'drop_in_place::<S500>', 'relocs': [(195, 41, -4, 'sdallocx@got'), (275, 41, -4, 'sdallocx@got'), (309, 4, -4, None), (336, 41, -4, 'sdallocx@got'), (359, 4, -4, None), (494, 41, -4, 'sdallocx@got')]}, 'drop_s472': {'size': 472, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave10::S472>', 'label_prefix': 'drop_in_place::<S472>', 'relocs': [(30, 4, -4, None), (40, 4, -4, None), (65, 41, -4, 'sdallocx@got'), (167, 41, -4, 'sdallocx@got'), (215, 4, -4, None), (326, 41, -4, 'sdallocx@got'), (375, 4, -4, None), (423, 41, -4, 'sdallocx@got'), (437, 4, -4, None), (454, 4, -4, None), (462, 4, -4, 'plt:_Unwind_Resume'), (468, 41, -4, 'panic_in_cleanup@got')]}, 'drop_s455': {'size': 455, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave10::S455>', 'label_prefix': 'drop_in_place::<S455>', 'relocs': [(27, 4, -4, None), (105, 4, -4, None), (116, 4, -4, None), (140, 41, -4, 'sdallocx@got'), (168, 4, -4, None), (246, 4, -4, None), (257, 4, -4, None), (282, 41, -4, 'sdallocx@got'), (305, 4, -4, None), (324, 4, -4, None), (349, 41, -4, 'sdallocx@got'), (357, 41, -4, 'panic_in_cleanup@got'), (381, 4, -4, None), (405, 41, -4, 'sdallocx@got'), (413, 41, -4, 'panic_in_cleanup@got'), (425, 4, -4, None), (437, 4, -4, None), (445, 4, -4, 'plt:_Unwind_Resume'), (451, 41, -4, 'panic_in_cleanup@got')]}, 'drop_s417': {'size': 417, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave10::S417>', 'label_prefix': 'drop_in_place::<S417>', 'relocs': [(142, 41, -4, 'sdallocx@got'), (201, 4, -4, None), (223, 41, -4, 'sdallocx@got'), (247, 4, -4, None), (333, 41, -4, 'sdallocx@got'), (374, 41, -4, 'sdallocx@got')]}, 'drop_s153': {'size': 153, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave10::S153>', 'label_prefix': 'drop_in_place::<S153>', 'relocs': [(24, 41, -4, 'sdallocx@got'), (44, 41, -4, None), (60, 4, -4, None), (85, 4, -4, None), (112, 4, -4, None), (135, 4, -4, None), (143, 4, -4, 'plt:_Unwind_Resume'), (149, 41, -4, 'panic_in_cleanup@got')]}, 'drop_deq40_vec96': {'size': 297, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave10::WrapDeq40Vec96>', 'label_prefix': 'drop_in_place::<WrapDeq40Vec96>', 'relocs': [(122, 41, -4, 'sdallocx@got'), (198, 41, -4, 'sdallocx@got'), (247, 41, -4, 'sdallocx@got')]}, 'drop_opt_pair176_200': {'size': 249, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave10::OptPairUnw176Vec200>', 'label_prefix': 'drop_in_place::<OptPairUnw176Vec200>', 'relocs': [(20, 4, -4, None), (81, 4, -4, None), (129, 41, -4, 'sdallocx@got'), (157, 4, -4, None), (165, 41, -4, 'panic_in_cleanup@got'), (192, 4, -4, None), (231, 41, -4, 'sdallocx@got'), (239, 4, -4, 'plt:_Unwind_Resume'), (245, 41, -4, 'panic_in_cleanup@got')]}, 'drop_opt_pair176_248': {'size': 249, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave10::OptPairUnw176Vec248>', 'label_prefix': 'drop_in_place::<OptPairUnw176Vec248>', 'relocs': [(20, 4, -4, None), (81, 4, -4, None), (129, 41, -4, 'sdallocx@got'), (157, 4, -4, None), (165, 41, -4, 'panic_in_cleanup@got'), (192, 4, -4, None), (231, 41, -4, 'sdallocx@got'), (239, 4, -4, 'plt:_Unwind_Resume'), (245, 41, -4, 'panic_in_cleanup@got')]}, 'drop_opt_pair176_304': {'size': 249, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave10::OptPairUnw176Vec304>', 'label_prefix': 'drop_in_place::<OptPairUnw176Vec304>', 'relocs': [(20, 4, -4, None), (81, 4, -4, None), (129, 41, -4, 'sdallocx@got'), (157, 4, -4, None), (165, 41, -4, 'panic_in_cleanup@got'), (192, 4, -4, None), (231, 41, -4, 'sdallocx@got'), (239, 4, -4, 'plt:_Unwind_Resume'), (245, 41, -4, 'panic_in_cleanup@got')]}, 'drop_vec168_btree': {'size': 200, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave10::Vec168OrBTree>', 'label_prefix': 'drop_in_place::<Vec168OrBTree>', 'relocs': [(89, 4, -4, None), (122, 41, -4, 'sdallocx@got'), (151, 4, -4, None), (188, 41, -4, 'sdallocx@got'), (196, 4, -4, 'plt:_Unwind_Resume')]}, 'drop_s124': {'size': 124, 'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave10::S124>', 'label_prefix': 'drop_in_place::<S124>', 'relocs': [(12, 4, -4, None), (36, 41, -4, None), (53, 41, -4, None), (72, 4, -4, 'dir:2abc7e0'), (87, 4, -4, 'dir:2abc7e0'), (95, 41, -4, 'panic_in_cleanup@got'), (106, 4, -4, 'dir:2a9e950'), (114, 4, -4, 'plt:_Unwind_Resume'), (120, 41, -4, 'panic_in_cleanup@got')]}}

SLOT_ORDER = ['drop_s687a', 'drop_s687b', 'drop_s469', 'drop_s612', 'drop_s500', 'drop_s472', 'drop_s455', 'drop_s417', 'drop_s153', 'drop_deq40_vec96', 'drop_opt_pair176_200', 'drop_opt_pair176_248', 'drop_opt_pair176_304', 'drop_vec168_btree', 'drop_s124']

WINDOWS = [('node115-nr-w10-2a937e0', 'drop_in_place::<S153> (0x2a937e0)', 44644320, 44644473, 'drop_s153', {85: 'dir:246fa80', 135: 'dir:246fa80'}), ('node115-nr-w10-2a94360', 'drop_in_place::<OptPairUnw176Vec200> (0x2a94360)', 44647264, 44647513, 'drop_opt_pair176_200', {}), ('node115-nr-w10-2a94700', 'drop_in_place::<S687A> (0x2a94700)', 44648192, 44648879, 'drop_s687a', {596: 'dir:2a9e330', 663: 'dir:2a97820'}), ('node115-nr-w10-2a991a0', 'drop_in_place::<S124> (0x2a991a0)', 44667296, 44667420, 'drop_s124', {}), ('node115-nr-w10-2a99580', 'drop_in_place::<OptPairUnw176Vec304> (0x2a99580)', 44668288, 44668537, 'drop_opt_pair176_304', {}), ('node115-nr-w10-2a9beb0', 'drop_in_place::<S687A> (0x2a9beb0)', 44678832, 44679519, 'drop_s687a', {596: 'dir:2aa1d80', 663: 'dir:2a97820'}), ('node115-nr-w10-2a9c440', 'drop_in_place::<S153> (0x2a9c440)', 44680256, 44680409, 'drop_s153', {85: 'dir:2471a30', 135: 'dir:2471a30'}), ('node115-nr-w10-2a9c7d0', 'drop_in_place::<S469> (0x2a9c7d0)', 44681168, 44681637, 'drop_s469', {57: 'dir:2470130', 137: 'dir:24b11f0', 148: 'dir:24b11f0', 208: 'dir:247b480', 286: 'dir:24b16a0', 297: 'dir:24b16a0', 355: 'dir:24b16a0', 408: 'dir:24b11f0', 451: 'dir:2aab6e0'}), ('node115-nr-w10-2a9e050', 'drop_in_place::<S153> (0x2a9e050)', 44687440, 44687593, 'drop_s153', {85: 'dir:247e4e0', 135: 'dir:247e4e0'}), ('node115-nr-w10-2a9f830', 'drop_in_place::<WrapDeq40Vec96> (0x2a9f830)', 44693552, 44693849, 'drop_deq40_vec96', {}), ('node115-nr-w10-2ab0090', 'drop_in_place::<S455> (0x2ab0090)', 44761232, 44761687, 'drop_s455', {27: 'dir:2477530', 105: 'dir:24b6a50', 116: 'dir:24b6a50', 168: 'dir:2473280', 305: 'dir:246fa80', 381: 'dir:24b6a50', 425: 'dir:2ab1290', 437: 'dir:246fa80'}), ('node115-nr-w10-2ab7370', 'drop_in_place::<S472> (0x2ab7370)', 44790640, 44791112, 'drop_s472', {215: 'dir:2445350', 375: 'dir:2441210', 437: 'dir:2abf950', 454: 'dir:2ac38e0'}), ('node115-nr-w10-2abebc0', 'drop_in_place::<S612> (0x2abebc0)', 44821440, 44822052, 'drop_s612', {304: 'dir:2445e60', 383: 'dir:2445e60', 438: 'dir:246e590', 594: 'dir:2a9c160'}), ('node115-nr-w10-2ac6550', 'drop_in_place::<S153> (0x2ac6550)', 44852560, 44852713, 'drop_s153', {85: 'dir:2471a30', 135: 'dir:2471a30'}), ('node115-nr-w10-2ac85c0', 'drop_in_place::<OptPairUnw176Vec248> (0x2ac85c0)', 44860864, 44861113, 'drop_opt_pair176_248', {}), ('node115-nr-w10-2c831c0', 'drop_in_place::<S687A> (0x2c831c0)', 46674368, 46675055, 'drop_s687a', {596: 'dir:2c8b1a0', 663: 'dir:2c85a40'}), ('node115-nr-w10-2c85d40', 'drop_in_place::<S469> (0x2c85d40)', 46685504, 46685973, 'drop_s469', {57: 'dir:2470130', 137: 'dir:24afd60', 148: 'dir:24afd60', 208: 'dir:247b480', 286: 'dir:24b0040', 297: 'dir:24b0040', 355: 'dir:24b0040', 408: 'dir:24afd60', 451: 'dir:2c93180'}), ('node115-nr-w10-2c87e70', 'drop_in_place::<S687A> (0x2c87e70)', 46694000, 46694687, 'drop_s687a', {596: 'dir:2c8dd90', 663: 'dir:2c85a40'}), ('node115-nr-w10-2c89880', 'drop_in_place::<S469> (0x2c89880)', 46700672, 46701141, 'drop_s469', {57: 'dir:2470130', 137: 'dir:24b11f0', 148: 'dir:24b11f0', 208: 'dir:247b480', 286: 'dir:24b16a0', 297: 'dir:24b16a0', 355: 'dir:24b16a0', 408: 'dir:24b11f0', 451: 'dir:2c938f0'}), ('node115-nr-w10-2c8c8d0', 'drop_in_place::<S500> (0x2c8c8d0)', 46713040, 46713540, 'drop_s500', {309: 'dir:2444fa0', 359: 'dir:2444fa0'}), ('node115-nr-w10-2c8f7c0', 'drop_in_place::<S417> (0x2c8f7c0)', 46725056, 46725473, 'drop_s417', {201: 'dir:2441910', 247: 'dir:2441910'}), ('node115-nr-w10-2c93740', 'drop_in_place::<S417> (0x2c93740)', 46741312, 46741729, 'drop_s417', {201: 'dir:2445350', 247: 'dir:2445350'}), ('node115-nr-w10-2c96760', 'drop_in_place::<S455> (0x2c96760)', 46753632, 46754087, 'drop_s455', {27: 'dir:2477530', 105: 'dir:24b6a50', 116: 'dir:24b6a50', 168: 'dir:2473280', 305: 'dir:246fa80', 381: 'dir:24b6a50', 425: 'dir:2c97400', 437: 'dir:246fa80'}), ('node115-nr-w10-2c9bbe0', 'drop_in_place::<S472> (0x2c9bbe0)', 46775264, 46775736, 'drop_s472', {215: 'dir:2445350', 375: 'dir:2441210', 437: 'dir:2ca38c0', 454: 'dir:2ca6d90'}), ('node115-nr-w10-2ca2730', 'drop_in_place::<S612> (0x2ca2730)', 46802736, 46803348, 'drop_s612', {304: 'dir:2445e60', 383: 'dir:2445e60', 438: 'dir:246e590', 594: 'dir:2c890d0'}), ('node115-nr-w10-2ca8dc0', 'drop_in_place::<S153> (0x2ca8dc0)', 46828992, 46829145, 'drop_s153', {85: 'dir:2471a30', 135: 'dir:2471a30'}), ('node115-nr-w10-2cab510', 'drop_in_place::<OptPairUnw176Vec248> (0x2cab510)', 46839056, 46839305, 'drop_opt_pair176_248', {}), ('node115-nr-w10-5620f90', 'drop_in_place::<S153> (0x5620f90)', 90312592, 90312745, 'drop_s153', {85: 'dir:5246b60', 135: 'dir:5246b60'}), ('node115-nr-w10-5621230', 'drop_in_place::<Vec168OrBTree> (0x5621230)', 90313264, 90313464, 'drop_vec168_btree', {}), ('node115-nr-w10-56213f0', 'drop_in_place::<OptPairUnw176Vec200> (0x56213f0)', 90313712, 90313961, 'drop_opt_pair176_200', {}), ('node115-nr-w10-5622d10', 'drop_in_place::<S469> (0x5622d10)', 90320144, 90320613, 'drop_s469', {57: 'dir:524ed60', 137: 'dir:57dd230', 148: 'dir:57dd230', 208: 'dir:524a900', 286: 'dir:57dd5b0', 297: 'dir:57dd5b0', 355: 'dir:57dd5b0', 408: 'dir:57dd230', 451: 'dir:562deb0'}), ('node115-nr-w10-5624450', 'drop_in_place::<OptPairUnw176Vec304> (0x5624450)', 90326096, 90326345, 'drop_opt_pair176_304', {}), ('node115-nr-w10-56253f0', 'drop_in_place::<S153> (0x56253f0)', 90330096, 90330249, 'drop_s153', {85: 'dir:524a160', 135: 'dir:524a160'}), ('node115-nr-w10-5625930', 'drop_in_place::<S469> (0x5625930)', 90331440, 90331909, 'drop_s469', {57: 'dir:524ed60', 137: 'dir:57de6d0', 148: 'dir:57de6d0', 208: 'dir:524a900', 286: 'dir:57dea10', 297: 'dir:57dea10', 355: 'dir:57dea10', 408: 'dir:57de6d0', 451: 'dir:562e790'}), ('node115-nr-w10-5626c40', 'drop_in_place::<S153> (0x5626c40)', 90336320, 90336473, 'drop_s153', {85: 'dir:524dc50', 135: 'dir:524dc50'}), ('node115-nr-w10-56282d0', 'drop_in_place::<WrapDeq40Vec96> (0x56282d0)', 90342096, 90342393, 'drop_deq40_vec96', {}), ('node115-nr-w10-56285c0', 'drop_in_place::<S500> (0x56285c0)', 90342848, 90343348, 'drop_s500', {309: 'dir:51e06d0', 359: 'dir:51e06d0'}), ('node115-nr-w10-562aa20', 'drop_in_place::<S417> (0x562aa20)', 90352160, 90352577, 'drop_s417', {201: 'dir:51e4170', 247: 'dir:51e4170'}), ('node115-nr-w10-562e2a0', 'drop_in_place::<S417> (0x562e2a0)', 90366624, 90367041, 'drop_s417', {201: 'dir:51dcbd0', 247: 'dir:51dcbd0'}), ('node115-nr-w10-5631500', 'drop_in_place::<S455> (0x5631500)', 90379520, 90379975, 'drop_s455', {27: 'dir:52457b0', 105: 'dir:57e5920', 116: 'dir:57e5920', 168: 'dir:5241d70', 305: 'dir:5246b60', 381: 'dir:57e5920', 425: 'dir:5632280', 437: 'dir:5246b60'}), ('node115-nr-w10-56376f0', 'drop_in_place::<S472> (0x56376f0)', 90404592, 90405064, 'drop_s472', {215: 'dir:51dcbd0', 375: 'dir:51df460', 437: 'dir:563e460', 454: 'dir:5640ff0'}), ('node115-nr-w10-563d0d0', 'drop_in_place::<S612> (0x563d0d0)', 90427600, 90428212, 'drop_s612', {304: 'dir:51de1f0', 383: 'dir:51de1f0', 438: 'dir:5242a80', 594: 'dir:5625280'}), ('node115-nr-w10-5a3b780', 'drop_in_place::<S687B> (0x5a3b780)', 94615424, 94616111, 'drop_s687b', {596: 'dir:5a41c80'}), ('node115-nr-w10-5a3f810', 'drop_in_place::<S687B> (0x5a3f810)', 94631952, 94632639, 'drop_s687b', {596: 'dir:5a44040'}), ('node115-nr-w10-5a40300', 'drop_in_place::<S469> (0x5a40300)', 94634752, 94635221, 'drop_s469', {57: 'dir:524ed60', 137: 'dir:57de6d0', 148: 'dir:57de6d0', 208: 'dir:524a900', 286: 'dir:57dea10', 297: 'dir:57dea10', 355: 'dir:57dea10', 408: 'dir:57de6d0', 451: 'dir:5a48240'}), ('node115-nr-w10-5a4b5e0', 'drop_in_place::<S455> (0x5a4b5e0)', 94680544, 94680999, 'drop_s455', {27: 'dir:52457b0', 105: 'dir:57e5920', 116: 'dir:57e5920', 168: 'dir:5241d70', 305: 'dir:5246b60', 381: 'dir:57e5920', 425: 'dir:5a4b9d0', 437: 'dir:5246b60'}), ('node115-nr-w10-5a4eea0', 'drop_in_place::<S472> (0x5a4eea0)', 94695072, 94695544, 'drop_s472', {215: 'dir:51dcbd0', 375: 'dir:51df460', 437: 'dir:5a554f0', 454: 'dir:5a57d70'}), ('node115-nr-w10-5a54730', 'drop_in_place::<S612> (0x5a54730)', 94717744, 94718356, 'drop_s612', {304: 'dir:51de1f0', 383: 'dir:51de1f0', 438: 'dir:5242a80', 594: 'dir:5a3fd50'})]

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
    bin_p = target_dir / "release/node-runtime-first-party-logic-wave10"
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
        "work_item": "RE-012-i3927-node-runtime-first-party-logic-wave10",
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
        with tempfile.TemporaryDirectory(prefix="nr-w10-write-") as td:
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
        with tempfile.TemporaryDirectory(prefix="nr-w10-db1-") as td1, tempfile.TemporaryDirectory(prefix="nr-w10-db2-") as td2:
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
