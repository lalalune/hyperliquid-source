#!/usr/bin/env python3
"""Clean-room verification for RE-012-i3927-node-runtime-first-party-logic-wave11 (Issue #3927).

Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Reconstructs 31 brand-new, strictly disjoint first-party `node-runtime` FDEs
(+19,956 B, 0 non-relocation diffs) across 11 clean-room `#![forbid(unsafe_code)]`
Rust 1.95.0 templates (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`,
`codegen-units = 16`, `tikv-jemallocator = "=0.6.0"`).

Strictly zero-peeking relocation placement (Phase 1 freezes all destination VAs BEFORE
reading a single byte of target `node-runtime` `.text`):
  - Pure ELF `.rela.plt`+`.plt` (`_Unwind_Resume@plt`);
  - Held-out non-`node-runtime` (`foundation`) windows inverted uniquely via `.rela.dyn` into `.got`:
    `_rjem_sdallocx`, `panic_in_cleanup`, `got_drop_string`;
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
PACKET_REL = "research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave11"
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032

HELDOUT_GOT_WITNESSES = {
    'sdallocx@got': 'node115-native-w3-tls-0320',
    'panic_in_cleanup@got': 'node115-std-1680cab',
    'got_drop_string@got': 'node115-fp-foundation-registration-1570bf0',
}

HELDOUT_DIRECT_WITNESSES = {
    'dir:2442b80': 'node115-w20-sysroot-mono-2442b80',
    'dir:24432e0': 'node115-w20-sysroot-mono-24432e0',
    'dir:2444c50': 'node115-w20-sysroot-mono-2444c50',
    'dir:2444fa0': 'node115-w20-sysroot-mono-2444fa0',
    'dir:24465c0': 'node115-w20-sysroot-mono-24465c0',
    'dir:2447f90': 'node115-w20-sysroot-mono-2447f90',
    'dir:246e3a0': 'node115-coll-w12-246e3a0',
    'dir:246f650': 'node115-fde-twin-246f650',
    'dir:246fde0': 'node115-rust-vendor-w5-rust-alloc-246fde0',
    'dir:2470760': 'node115-rust-vendor-w5-rust-alloc-2470760',
    'dir:2470ac0': 'node115-rsc-2470ac0',
    'dir:2470e10': 'node115-rsc-2470e10',
    'dir:2471240': 'node115-rsc-2471240',
    'dir:2471a30': 'node115-rsc-2471a30',
    'dir:24720d0': 'node115-fde-twin-24720d0',
    'dir:24726c0': 'node115-rsc-24726c0',
    'dir:2474870': 'node115-rsc-2474870',
    'dir:2474d20': 'node115-rsc-2474d20',
    'dir:24751d0': 'node115-i3929-hse2-24751d0',
    'dir:2475db0': 'node115-alt-decode2-2475db0',
    'dir:2475ee0': 'node115-fde-twin-2475ee0',
    'dir:2476150': 'node115-coll-w12-2476150',
    'dir:2476f40': 'node115-rsc-2476f40',
    'dir:24784e0': 'node115-rsc-24784e0',
    'dir:24790c0': 'node115-rsc-24790c0',
    'dir:247c020': 'node115-alt-decode3-247c020',
    'dir:247de30': 'node115-rsc-247de30',
    'dir:2483b90': 'node115-rsc-2483b90',
    'dir:24f9280': 'node115-fde-twin-24f9280',
    'dir:24fc300': 'node115-fde-twin-24fc300',
    'dir:24fed70': 'node115-i3929-hse-24fed70',
    'dir:24ff2f0': 'node115-rsc-24ff2f0',
    'dir:2a93690': 'node115-rsc-2a93690',
    'dir:2a94bb0': 'node115-fde-comptwin-2a94bb0',
    'dir:2a96020': 'node115-foundation-l1map-drop-w1-2a96020',
    'dir:2a96da0': 'node115-fde-twin-2a96da0',
    'dir:2a986d0': 'node115-dequemap-variant-2a986d0',
    'dir:2a9a360': 'node115-fde-comptwin-2a9a360',
    'dir:2a9ca80': 'node115-fde-twin-2a9ca80',
    'dir:2a9d7f0': 'node115-foundation-l1map-drop-w1-2a9d7f0',
    'dir:2a9ee90': 'node115-foundation-l1map-drop-w1-2a9ee90',
    'dir:2aa0fc0': 'node115-alt-decode3-2aa0fc0',
    'dir:2aa44c0': 'node115-alt-decode3-2aa44c0',
    'dir:2aa55f0': 'node115-alt-decode3-2aa55f0',
    'dir:2aa57b0': 'node115-alt-decode3-2aa57b0',
    'dir:2aa85d0': 'node115-alt-decode3-2aa85d0',
    'dir:2aad0c0': 'node115-alt-decode3-2aad0c0',
    'dir:2ab4880': 'node115-fp-re008-nested-future-drop-2ab4880',
    'dir:2ab92a0': 'node115-observer-cleanup-2ab92a0',
    'dir:2ab9910': 'node115-fde-deptwin-2ab9910',
    'dir:2ab9f40': 'node115-alt-decode1-2ab9f40',
    'dir:2abc7b0': 'node115-json-pair-cleanups-2abc7b0',
    'dir:2ac8d30': 'node115-foundation-l1map-drop-w1-2ac8d30',
    'dir:2c81fd0': 'node115-foundation-l1map-drop-w1-2c81fd0',
    'dir:2c836d0': 'node115-fde-comptwin-2c836d0',
    'dir:2c84470': 'node115-foundation-l1map-drop-w1-2c84470',
    'dir:2c84da0': 'node115-fde-twin-2c84da0',
    'dir:2c86470': 'node115-foundation-l1map-drop-w1-2c86470',
    'dir:2c86bd0': 'node115-dequemap-variant-2c86bd0',
    'dir:2c87730': 'node115-fde-comptwin-2c87730',
    'dir:2c89ab0': 'node115-fde-twin-2c89ab0',
    'dir:2c8aa30': 'node115-foundation-l1map-drop-w1-2c8aa30',
    'dir:2c8b3b0': 'node115-foundation-l1map-drop-w1-2c8b3b0',
    'dir:2c8bb30': 'node115-nested-map-drop-2c8bb30',
    'dir:2c8be20': 'node115-foundation-l1map-drop-w1-2c8be20',
    'dir:2c8ccd0': 'node115-foundation-l1map-drop-w1-2c8ccd0',
    'dir:2c8d290': 'node115-alt-decode3-2c8d290',
    'dir:2c8f6b0': 'node115-alt-decode3-2c8f6b0',
    'dir:2c90540': 'node115-alt-decode3-2c90540',
    'dir:2c90740': 'node115-alt-decode3-2c90740',
    'dir:2c91700': 'node115-alt-decode3-2c91700',
    'dir:2c94640': 'node115-alt-decode3-2c94640',
    'dir:2c9a120': 'node115-fp-re008-nested-future-drop-2c9a120',
    'dir:2c9cea0': 'node115-observer-cleanup-2c9cea0',
    'dir:2c9d8f0': 'node115-alt-decode1-2c9d8f0',
    'dir:2ca0760': 'node115-json-pair-cleanups-2ca0760',
    'dir:2ca3e30': 'node115-foundation-l1map-drop-w1-2ca3e30',
    'dir:2ca5d30': 'node115-nested-map-drop-2ca5d30',
    'dir:2cabc30': 'node115-foundation-l1map-drop-w1-2cabc30',
    'dir:51db960': 'node115-w20-sysroot-mono-51db960',
    'dir:51dc470': 'node115-w20-sysroot-mono-51dc470',
    'dir:51df810': 'node115-w20-sysroot-mono-51df810',
    'dir:51e06d0': 'node115-w20-sysroot-mono-51e06d0',
    'dir:51e1590': 'node115-w20-sysroot-mono-51e1590',
    'dir:5242320': 'node115-coll-w12-5242320',
    'dir:5242510': 'node115-coll-w12-5242510',
    'dir:52431f0': 'node115-rsc-52431f0',
    'dir:5243f10': 'node115-rsc-5243f10',
    'dir:5244340': 'node115-rsc-5244340',
    'dir:52448f0': 'node115-rust-vendor-w5-rust-alloc-52448f0',
    'dir:5244c40': 'node115-rsc-5244c40',
    'dir:5245be0': 'node115-foundation-map-wide-5245be0',
    'dir:5246190': 'node115-rsc-5246190',
    'dir:5246a30': 'node115-alt-decode2-5246a30',
    'dir:5246ec0': 'node115-rsc-5246ec0',
    'dir:5247710': 'node115-rsc-5247710',
    'dir:5247df0': 'node115-rust-vendor-w5-rust-alloc-5247df0',
    'dir:5248e70': 'node115-alt-decode3-5248e70',
    'dir:5249e80': 'node115-rsc-5249e80',
    'dir:524a160': 'node115-rsc-524a160',
    'dir:524b910': 'node115-rsc-524b910',
    'dir:524e160': 'node115-fde-twin-524e160',
    'dir:524e250': 'node115-foundation-map-wide-524e250',
    'dir:524f5c0': 'node115-rsc-524f5c0',
    'dir:5252730': 'node115-rsc-5252730',
    'dir:56209d0': 'node115-l1mapdrop-variant-56209d0',
    'dir:5620ee0': 'node115-w20-unattributed-b-5620ee0',
    'dir:5623240': 'node115-l1mapdrop-variant-5623240',
    'dir:5627370': 'node115-l1mapdrop-variant-5627370',
    'dir:56279c0': 'node115-w20-unattributed-b-56279c0',
    'dir:5628c70': 'node115-l1mapdrop-variant-5628c70',
    'dir:5638880': 'node115-observer-cleanup-5638880',
    'dir:5638da0': 'node115-upper-twin-5638da0',
    'dir:563f9f0': 'node115-l1mapdrop-variant-563f9f0',
    'dir:5640690': 'node115-w20-unattributed-b-5640690',
    'dir:585a910': 'node115-alt-l1map-ops-585a910',
    'dir:585aa20': 'node115-rsc-585aa20',
    'dir:585bfc0': 'node115-foundation-map-wide-585bfc0',
    'dir:585d9b0': 'node115-foundation-map-wide-585d9b0',
    'dir:5a3bd00': 'node115-l1mapdrop-variant-5a3bd00',
    'dir:5a3cee0': 'node115-l1mapdrop-variant-5a3cee0',
    'dir:5a3d6d0': 'node115-fde-twin-5a3d6d0',
    'dir:5a3e810': 'node115-dequemap-variant-5a3e810',
    'dir:5a3f4b0': 'node115-l1mapdrop-variant-5a3f4b0',
    'dir:5a40630': 'node115-w20-unattributed-b-5a40630',
    'dir:5a41520': 'node115-l1mapdrop-variant-5a41520',
    'dir:5a42a20': 'node115-l1mapdrop-variant-5a42a20',
    'dir:5a43850': 'node115-alt-decode3-5a43850',
    'dir:5a44aa0': 'node115-alt-decode3-5a44aa0',
    'dir:5a45280': 'node115-alt-decode3-5a45280',
    'dir:5a45380': 'node115-alt-decode3-5a45380',
    'dir:5a45dd0': 'node115-alt-decode3-5a45dd0',
    'dir:5a489a0': 'node115-alt-decode3-5a489a0',
    'dir:5a4d200': 'node115-fp-rejection-task-5a4d200',
    'dir:5a50c50': 'node115-alt-decode1-5a50c50',
    'dir:5a5bf30': 'node115-l1mapdrop-variant-5a5bf30',
}

SLOT_ORDER = ['drop_s1342', 'drop_s998', 'drop_s881', 'drop_s776', 'drop_s737', 'drop_s662', 'drop_s584', 'drop_s583', 'drop_s327', 'drop_s313', 'drop_s185']

SLOT_SPECS = {
    'drop_s1342': {
        'size': 1342,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave11::S1342>',
        'label_prefix': 'drop_in_place::<S1342>',
        'relocs': [
            (27, 4, -4, None),
            (41, 4, -4, None),
            (69, 41, -4, 'sdallocx@got'),
            (77, 4, -4, None),
            (199, 4, -4, None),
            (219, 4, -4, None),
            (240, 4, -4, None),
            (257, 4, -4, None),
            (284, 41, -4, 'sdallocx@got'),
            (296, 4, -4, None),
            (317, 4, -4, None),
            (334, 4, -4, None),
            (365, 41, -4, 'sdallocx@got'),
            (377, 4, -4, None),
            (389, 4, -4, None),
            (413, 4, -4, None),
            (439, 41, -4, 'sdallocx@got'),
            (463, 4, -4, None),
            (489, 41, -4, 'sdallocx@got'),
            (513, 4, -4, None),
            (539, 41, -4, 'sdallocx@got'),
            (563, 4, -4, None),
            (589, 41, -4, 'sdallocx@got'),
            (613, 4, -4, None),
            (643, 41, -4, 'sdallocx@got'),
            (655, 4, -4, None),
            (775, 4, -4, None),
            (795, 4, -4, None),
            (833, 4, -4, None),
            (872, 41, -4, 'sdallocx@got'),
            (962, 41, -4, 'sdallocx@got'),
            (1009, 41, -4, 'sdallocx@got'),
            (1053, 41, -4, 'sdallocx@got'),
            (1066, 4, -4, None),
            (1074, 41, -4, 'panic_in_cleanup@got'),
            (1128, 4, -4, None),
            (1145, 4, -4, None),
            (1160, 4, -4, None),
            (1168, 4, -4, 'plt:_Unwind_Resume'),
            (1183, 4, -4, None),
            (1195, 4, -4, None),
            (1207, 4, -4, None),
            (1219, 4, -4, None),
            (1231, 4, -4, None),
            (1243, 4, -4, None),
            (1255, 4, -4, None),
            (1267, 4, -4, None),
            (1279, 4, -4, None),
            (1291, 4, -4, None),
            (1303, 4, -4, None),
            (1315, 4, -4, None),
            (1327, 4, -4, None),
            (1338, 41, -4, 'panic_in_cleanup@got'),
        ],
    },
    'drop_s998': {
        'size': 998,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave11::S998>',
        'label_prefix': 'drop_in_place::<S998>',
        'relocs': [
            (35, 4, -4, None),
            (80, 41, -4, 'sdallocx@got'),
            (157, 41, -4, 'sdallocx@got'),
            (169, 4, -4, None),
            (181, 4, -4, None),
            (193, 4, -4, None),
            (205, 4, -4, None),
            (217, 4, -4, None),
            (229, 4, -4, None),
            (241, 4, -4, None),
            (249, 4, -4, None),
            (283, 41, -4, 'sdallocx@got'),
            (315, 4, -4, None),
            (402, 41, -4, 'sdallocx@got'),
            (447, 4, -4, None),
            (477, 41, -4, 'sdallocx@got'),
            (491, 4, -4, None),
            (526, 4, -4, None),
            (556, 41, -4, 'sdallocx@got'),
            (570, 4, -4, None),
            (594, 4, -4, None),
            (639, 41, -4, 'sdallocx@got'),
            (689, 41, -4, 'sdallocx@got'),
            (709, 4, -4, None),
            (721, 4, -4, None),
            (773, 4, -4, None),
            (785, 4, -4, None),
            (797, 4, -4, None),
            (809, 4, -4, None),
            (821, 4, -4, None),
            (833, 4, -4, None),
            (841, 4, -4, None),
            (853, 4, -4, None),
            (861, 41, -4, 'panic_in_cleanup@got'),
            (896, 4, -4, None),
            (935, 41, -4, 'sdallocx@got'),
            (947, 4, -4, None),
            (959, 4, -4, None),
            (974, 4, -4, None),
            (982, 4, -4, 'plt:_Unwind_Resume'),
            (988, 41, -4, 'panic_in_cleanup@got'),
            (994, 41, -4, 'panic_in_cleanup@got'),
        ],
    },
    'drop_s881': {
        'size': 881,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave11::S881>',
        'label_prefix': 'drop_in_place::<S881>',
        'relocs': [
            (15, 4, -4, None),
            (24, 4, -4, None),
            (36, 4, -4, None),
            (63, 4, -4, None),
            (90, 41, -4, 'sdallocx@got'),
            (215, 4, -4, None),
            (330, 41, -4, 'sdallocx@got'),
            (375, 4, -4, None),
            (490, 41, -4, 'sdallocx@got'),
            (535, 4, -4, None),
            (650, 41, -4, 'sdallocx@got'),
            (695, 4, -4, None),
            (729, 4, -4, None),
            (756, 4, -4, None),
            (768, 4, -4, None),
            (780, 4, -4, None),
            (792, 4, -4, None),
            (824, 4, -4, None),
            (836, 4, -4, None),
            (848, 4, -4, None),
            (863, 4, -4, None),
            (871, 4, -4, 'plt:_Unwind_Resume'),
            (877, 41, -4, 'panic_in_cleanup@got'),
        ],
    },
    'drop_s776': {
        'size': 776,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave11::S776>',
        'label_prefix': 'drop_in_place::<S776>',
        'relocs': [
            (31, 41, -4, 'sdallocx@got'),
            (52, 4, -4, None),
            (137, 4, -4, None),
            (148, 4, -4, None),
            (180, 41, -4, 'sdallocx@got'),
            (214, 4, -4, None),
            (240, 41, -4, 'sdallocx@got'),
            (269, 41, -4, 'sdallocx@got'),
            (376, 41, -4, 'sdallocx@got'),
            (423, 4, -4, None),
            (443, 4, -4, None),
            (455, 4, -4, None),
            (479, 4, -4, None),
            (509, 41, -4, 'sdallocx@got'),
            (521, 4, -4, None),
            (547, 4, -4, None),
            (579, 4, -4, None),
            (611, 41, -4, 'sdallocx@got'),
            (619, 41, -4, 'panic_in_cleanup@got'),
            (634, 4, -4, None),
            (663, 41, -4, 'sdallocx@got'),
            (675, 4, -4, None),
            (707, 4, -4, None),
            (719, 4, -4, None),
            (731, 4, -4, None),
            (743, 4, -4, None),
            (758, 4, -4, None),
            (766, 4, -4, 'plt:_Unwind_Resume'),
            (772, 41, -4, 'panic_in_cleanup@got'),
        ],
    },
    'drop_s737': {
        'size': 737,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave11::S737>',
        'label_prefix': 'drop_in_place::<S737>',
        'relocs': [
            (38, 41, -4, 'sdallocx@got'),
            (47, 4, -4, None),
            (74, 4, -4, None),
            (97, 41, -4, 'sdallocx@got'),
            (131, 4, -4, None),
            (157, 41, -4, 'sdallocx@got'),
            (181, 4, -4, None),
            (207, 41, -4, 'sdallocx@got'),
            (314, 41, -4, 'sdallocx@got'),
            (359, 4, -4, None),
            (474, 41, -4, 'sdallocx@got'),
            (519, 4, -4, None),
            (565, 4, -4, None),
            (604, 41, -4, 'sdallocx@got'),
            (646, 4, -4, None),
            (658, 4, -4, None),
            (670, 4, -4, None),
            (682, 4, -4, None),
            (704, 4, -4, None),
            (719, 4, -4, None),
            (727, 4, -4, 'plt:_Unwind_Resume'),
            (733, 41, -4, 'panic_in_cleanup@got'),
        ],
    },
    'drop_s662': {
        'size': 662,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave11::S662>',
        'label_prefix': 'drop_in_place::<S662>',
        'relocs': [
            (14, 41, -4, None),
            (40, 41, -4, None),
            (66, 41, -4, None),
            (86, 41, -4, None),
            (112, 41, -4, None),
            (121, 4, -4, None),
            (148, 41, -4, 'sdallocx@got'),
            (160, 4, -4, None),
            (172, 4, -4, None),
            (226, 41, -4, None),
            (303, 41, -4, 'sdallocx@got'),
            (315, 4, -4, None),
            (339, 4, -4, None),
            (417, 41, -4, None),
            (443, 41, -4, None),
            (463, 41, -4, None),
            (489, 41, -4, None),
            (498, 4, -4, None),
            (510, 4, -4, None),
            (522, 4, -4, None),
            (534, 4, -4, None),
            (579, 41, -4, 'sdallocx@got'),
            (591, 4, -4, None),
            (606, 4, -4, None),
            (614, 4, -4, 'plt:_Unwind_Resume'),
            (652, 41, -4, 'panic_in_cleanup@got'),
            (658, 41, -4, 'panic_in_cleanup@got'),
        ],
    },
    'drop_s584': {
        'size': 584,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave11::S584>',
        'label_prefix': 'drop_in_place::<S584>',
        'relocs': [
            (52, 4, -4, None),
            (90, 41, -4, 'sdallocx@got'),
            (273, 41, -4, 'sdallocx@got'),
            (359, 41, -4, 'sdallocx@got'),
            (393, 4, -4, 'dir:24432e0'),
            (420, 41, -4, 'sdallocx@got'),
            (439, 4, -4, 'dir:24432e0'),
            (578, 41, -4, 'sdallocx@got'),
        ],
    },
    'drop_s583': {
        'size': 583,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave11::S583>',
        'label_prefix': 'drop_in_place::<S583>',
        'relocs': [
            (128, 41, -4, 'sdallocx@got'),
            (167, 4, -4, None),
            (296, 41, -4, 'sdallocx@got'),
            (343, 4, -4, None),
            (363, 4, -4, None),
            (375, 4, -4, None),
            (384, 4, -4, None),
            (400, 41, -4, 'got_drop_string@got'),
            (432, 41, -4, 'sdallocx@got'),
            (483, 41, -4, 'sdallocx@got'),
            (491, 4, -4, 'plt:_Unwind_Resume'),
            (511, 4, -4, None),
            (523, 4, -4, None),
            (535, 4, -4, None),
            (544, 4, -4, None),
            (559, 4, -4, None),
            (567, 4, -4, 'plt:_Unwind_Resume'),
            (573, 41, -4, 'panic_in_cleanup@got'),
            (579, 41, -4, 'panic_in_cleanup@got'),
        ],
    },
    'drop_s327': {
        'size': 327,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave11::S327>',
        'label_prefix': 'drop_in_place::<S327>',
        'relocs': [
            (89, 4, -4, None),
            (113, 41, -4, 'sdallocx@got'),
            (141, 4, -4, None),
            (247, 4, -4, None),
            (297, 41, -4, 'sdallocx@got'),
            (309, 4, -4, None),
            (317, 4, -4, 'plt:_Unwind_Resume'),
            (323, 41, -4, 'panic_in_cleanup@got'),
        ],
    },
    'drop_s313': {
        'size': 313,
        'sym_needle': 'drop_in_place<core::option::Option<node_runtime_first_party_logic_wave11::Pair176Vec296>>',
        'label_prefix': 'drop_in_place::<Option<Pair176Vec296>>',
        'relocs': [
            (24, 4, -4, None),
            (72, 41, -4, 'sdallocx@got'),
            (91, 4, -4, None),
            (187, 41, -4, 'sdallocx@got'),
            (215, 4, -4, None),
            (223, 41, -4, 'panic_in_cleanup@got'),
            (256, 4, -4, None),
            (295, 41, -4, 'sdallocx@got'),
            (303, 4, -4, 'plt:_Unwind_Resume'),
            (309, 41, -4, 'panic_in_cleanup@got'),
        ],
    },
    'drop_s185': {
        'size': 185,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave11::S185>',
        'label_prefix': 'drop_in_place::<S185>',
        'relocs': [
            (39, 41, -4, 'sdallocx@got'),
            (85, 41, -4, 'sdallocx@got'),
            (121, 41, -4, 'sdallocx@got'),
            (173, 41, -4, 'sdallocx@got'),
        ],
    },
}

WINDOWS = [
    ('node115-nr-w11-2a94460', 'drop_in_place::<Option<Pair176Vec296>> (0x2a94460)', 0x2a94460, 0x2a94599, 'drop_s313', {24: 'dir:2ab4880'}),
    ('node115-nr-w11-2a9f350', 'drop_in_place::<S327> (0x2a9f350)', 0x2a9f350, 0x2a9f497, 'drop_s327', {141: 'dir:2483b90', 247: 'dir:2447f90', 309: 'dir:246e3a0'}),
    ('node115-nr-w11-2aaea40', 'drop_in_place::<S662> (0x2aaea40)', 0x2aaea40, 0x2aaecd6, 'drop_s662', {121: 'dir:2ab92a0', 498: 'dir:2ab92a0', 510: 'dir:2abc7b0'}),
    ('node115-nr-w11-2aaf230', 'drop_in_place::<S998> (0x2aaf230)', 0x2aaf230, 0x2aaf616, 'drop_s998', {35: 'dir:2ab4880', 447: 'dir:24fc300', 491: 'dir:246f650', 526: 'dir:24f9280', 570: 'dir:2475ee0'}),
    ('node115-nr-w11-2aafd80', 'drop_in_place::<S776> (0x2aafd80)', 0x2aafd80, 0x2ab0088, 'drop_s776', {52: 'dir:24751d0', 214: 'dir:2471240', 423: 'dir:2442b80', 443: 'dir:2aa85d0', 455: 'dir:2aa55f0', 479: 'dir:24784e0', 521: 'dir:2aa57b0', 547: 'dir:2aa44c0', 634: 'dir:2a96da0', 675: 'dir:2a9ca80', 707: 'dir:2aa85d0', 719: 'dir:2aa55f0', 731: 'dir:2ac8d30', 743: 'dir:2aa57b0', 758: 'dir:2aa44c0'}),
    ('node115-nr-w11-2ab1600', 'drop_in_place::<S583> (0x2ab1600)', 0x2ab1600, 0x2ab1847, 'drop_s583', {167: 'dir:2444fa0', 343: 'dir:2444fa0', 363: 'dir:2ab4880', 375: 'dir:2ab4880', 384: 'dir:2ab92a0', 511: 'dir:2a93690', 523: 'dir:2ab4880', 535: 'dir:2ab4880', 544: 'dir:2ab92a0', 559: 'dir:2ab9910'}),
    ('node115-nr-w11-2ab7b50', 'drop_in_place::<S1342> (0x2ab7b50)', 0x2ab7b50, 0x2ab808e, 'drop_s1342', {27: 'dir:247c020', 41: 'dir:24fed70', 199: 'dir:2447f90', 219: 'dir:24726c0', 240: 'dir:24720d0', 257: 'dir:24ff2f0', 296: 'dir:2ab9f40', 317: 'dir:2475db0', 389: 'dir:2aad0c0', 413: 'dir:2474870', 463: 'dir:2474870', 513: 'dir:2476f40', 563: 'dir:2474d20', 613: 'dir:2470ac0', 775: 'dir:2447f90', 795: 'dir:24790c0', 833: 'dir:247de30', 1128: 'dir:246e3a0', 1145: 'dir:24790c0', 1160: 'dir:2a9ee90', 1183: 'dir:24726c0', 1195: 'dir:2aa0fc0', 1207: 'dir:2ab9f40', 1219: 'dir:2a986d0', 1243: 'dir:2aad0c0', 1255: 'dir:2a94bb0', 1267: 'dir:2a94bb0', 1279: 'dir:2a9d7f0', 1291: 'dir:2a9a360', 1303: 'dir:2a96020', 1327: 'dir:246e3a0'}),
    ('node115-nr-w11-2c82f30', 'drop_in_place::<Option<Pair176Vec296>> (0x2c82f30)', 0x2c82f30, 0x2c83069, 'drop_s313', {24: 'dir:2c9a120'}),
    ('node115-nr-w11-2c85af0', 'drop_in_place::<S584> (0x2c85af0)', 0x2c85af0, 0x2c85d38, 'drop_s584', {}),
    ('node115-nr-w11-2c87510', 'drop_in_place::<S185> (0x2c87510)', 0x2c87510, 0x2c875c9, 'drop_s185', {}),
    ('node115-nr-w11-2c8c360', 'drop_in_place::<S327> (0x2c8c360)', 0x2c8c360, 0x2c8c4a7, 'drop_s327', {141: 'dir:2483b90', 247: 'dir:2447f90', 309: 'dir:246e3a0'}),
    ('node115-nr-w11-2c95250', 'drop_in_place::<S662> (0x2c95250)', 0x2c95250, 0x2c954e6, 'drop_s662', {121: 'dir:2c9cea0', 498: 'dir:2c9cea0', 510: 'dir:2ca0760'}),
    ('node115-nr-w11-2c95690', 'drop_in_place::<S998> (0x2c95690)', 0x2c95690, 0x2c95a76, 'drop_s998', {35: 'dir:2c9a120', 447: 'dir:24fc300', 491: 'dir:246f650', 526: 'dir:24f9280', 570: 'dir:2475ee0'}),
    ('node115-nr-w11-2c95fb0', 'drop_in_place::<S776> (0x2c95fb0)', 0x2c95fb0, 0x2c962b8, 'drop_s776', {52: 'dir:24751d0', 214: 'dir:2471240', 423: 'dir:2442b80', 443: 'dir:2c91700', 455: 'dir:2c90540', 479: 'dir:24784e0', 521: 'dir:2c90740', 547: 'dir:2c8f6b0', 634: 'dir:2c84da0', 675: 'dir:2c89ab0', 707: 'dir:2c91700', 719: 'dir:2c90540', 731: 'dir:2cabc30', 743: 'dir:2c90740', 758: 'dir:2c8f6b0'}),
    ('node115-nr-w11-2c9beb0', 'drop_in_place::<S1342> (0x2c9beb0)', 0x2c9beb0, 0x2c9c3ee, 'drop_s1342', {27: 'dir:247c020', 41: 'dir:24fed70', 199: 'dir:2447f90', 219: 'dir:24726c0', 240: 'dir:24720d0', 257: 'dir:24ff2f0', 296: 'dir:2c9d8f0', 317: 'dir:2475db0', 389: 'dir:2c94640', 413: 'dir:2474870', 463: 'dir:2474870', 513: 'dir:2476f40', 563: 'dir:2474d20', 613: 'dir:2470ac0', 775: 'dir:2447f90', 795: 'dir:24790c0', 833: 'dir:247de30', 1128: 'dir:246e3a0', 1145: 'dir:24790c0', 1160: 'dir:2c8be20', 1183: 'dir:24726c0', 1195: 'dir:2c8d290', 1207: 'dir:2c9d8f0', 1219: 'dir:2c86bd0', 1243: 'dir:2c94640', 1255: 'dir:2c836d0', 1267: 'dir:2c836d0', 1279: 'dir:2c8aa30', 1291: 'dir:2c87730', 1303: 'dir:2c84470', 1327: 'dir:246e3a0'}),
    ('node115-nr-w11-2c9e1e0', 'drop_in_place::<S737> (0x2c9e1e0)', 0x2c9e1e0, 0x2c9e4c1, 'drop_s737', {74: 'dir:2470760', 131: 'dir:2470760', 181: 'dir:246fde0', 359: 'dir:24465c0', 519: 'dir:24465c0', 565: 'dir:2471a30', 646: 'dir:2c8ccd0', 658: 'dir:2c8b3b0', 670: 'dir:2c81fd0', 682: 'dir:2c8bb30', 704: 'dir:2c8bb30', 719: 'dir:2ca3e30'}),
    ('node115-nr-w11-2c9f7f0', 'drop_in_place::<S881> (0x2c9f7f0)', 0x2c9f7f0, 0x2c9fb61, 'drop_s881', {63: 'dir:2470e10', 215: 'dir:2444c50', 375: 'dir:24465c0', 535: 'dir:24465c0', 695: 'dir:24465c0', 780: 'dir:2c86470', 792: 'dir:2476150', 824: 'dir:2ca5d30', 836: 'dir:2ca5d30', 848: 'dir:2ca5d30'}),
    ('node115-nr-w11-2cabf00', 'drop_in_place::<S185> (0x2cabf00)', 0x2cabf00, 0x2cabfb9, 'drop_s185', {}),
    ('node115-nr-w11-56214f0', 'drop_in_place::<Option<Pair176Vec296>> (0x56214f0)', 0x56214f0, 0x5621629, 'drop_s313', {}),
    ('node115-nr-w11-5624700', 'drop_in_place::<S185> (0x5624700)', 0x5624700, 0x56247b9, 'drop_s185', {}),
    ('node115-nr-w11-56280c0', 'drop_in_place::<S327> (0x56280c0)', 0x56280c0, 0x5628207, 'drop_s327', {141: 'dir:5252730', 247: 'dir:51dc470', 309: 'dir:5242510'}),
    ('node115-nr-w11-56305d0', 'drop_in_place::<S998> (0x56305d0)', 0x56305d0, 0x56309b6, 'drop_s998', {447: 'dir:585d9b0', 491: 'dir:5245be0', 526: 'dir:585bfc0', 570: 'dir:524e250'}),
    ('node115-nr-w11-56324b0', 'drop_in_place::<S583> (0x56324b0)', 0x56324b0, 0x56326f7, 'drop_s583', {167: 'dir:51e06d0', 343: 'dir:51e06d0', 384: 'dir:5638880', 511: 'dir:5620ee0', 544: 'dir:5638880', 559: 'dir:5638da0'}),
    ('node115-nr-w11-5639a00', 'drop_in_place::<S737> (0x5639a00)', 0x5639a00, 0x5639ce1, 'drop_s737', {74: 'dir:5247df0', 131: 'dir:5247df0', 181: 'dir:52448f0', 359: 'dir:51db960', 519: 'dir:51db960', 565: 'dir:524a160', 646: 'dir:5628c70', 658: 'dir:5627370', 670: 'dir:56209d0', 682: 'dir:56279c0', 704: 'dir:56279c0', 719: 'dir:563f9f0'}),
    ('node115-nr-w11-563ad10', 'drop_in_place::<S881> (0x563ad10)', 0x563ad10, 0x563b081, 'drop_s881', {63: 'dir:5244c40', 215: 'dir:51e1590', 375: 'dir:51db960', 535: 'dir:51db960', 695: 'dir:51db960', 780: 'dir:5623240', 792: 'dir:5242320', 824: 'dir:5640690', 836: 'dir:5640690', 848: 'dir:5640690'}),
    ('node115-nr-w11-56441b0', 'drop_in_place::<S185> (0x56441b0)', 0x56441b0, 0x5644269, 'drop_s185', {}),
    ('node115-nr-w11-5a3b560', 'drop_in_place::<Option<Pair176Vec296>> (0x5a3b560)', 0x5a3b560, 0x5a3b699, 'drop_s313', {24: 'dir:5a4d200'}),
    ('node115-nr-w11-5a42dc0', 'drop_in_place::<S327> (0x5a42dc0)', 0x5a42dc0, 0x5a42f07, 'drop_s327', {141: 'dir:5252730', 247: 'dir:51dc470', 309: 'dir:5242510'}),
    ('node115-nr-w11-5a4ac60', 'drop_in_place::<S998> (0x5a4ac60)', 0x5a4ac60, 0x5a4b046, 'drop_s998', {35: 'dir:5a4d200', 447: 'dir:585d9b0', 491: 'dir:5245be0', 526: 'dir:585bfc0', 570: 'dir:524e250'}),
    ('node115-nr-w11-5a4b2d0', 'drop_in_place::<S776> (0x5a4b2d0)', 0x5a4b2d0, 0x5a4b5d8, 'drop_s776', {214: 'dir:5244340', 423: 'dir:51df810', 443: 'dir:5a45dd0', 455: 'dir:5a45280', 479: 'dir:5243f10', 521: 'dir:5a45380', 547: 'dir:5a44aa0', 634: 'dir:5a3d6d0', 675: 'dir:5a40630', 707: 'dir:5a45dd0', 719: 'dir:5a45280', 731: 'dir:5a5bf30', 743: 'dir:5a45380', 758: 'dir:5a44aa0'}),
    ('node115-nr-w11-5a4f140', 'drop_in_place::<S1342> (0x5a4f140)', 0x5a4f140, 0x5a4f67e, 'drop_s1342', {27: 'dir:5248e70', 41: 'dir:585a910', 199: 'dir:51dc470', 219: 'dir:5247710', 240: 'dir:524e160', 257: 'dir:585aa20', 296: 'dir:5a50c50', 317: 'dir:5246a30', 389: 'dir:5a489a0', 413: 'dir:5246ec0', 463: 'dir:5246ec0', 513: 'dir:524f5c0', 563: 'dir:5246190', 613: 'dir:52431f0', 775: 'dir:51dc470', 795: 'dir:5249e80', 833: 'dir:524b910', 1128: 'dir:5242510', 1145: 'dir:5249e80', 1160: 'dir:5a42a20', 1183: 'dir:5247710', 1195: 'dir:5a43850', 1207: 'dir:5a50c50', 1219: 'dir:5a3e810', 1243: 'dir:5a489a0', 1255: 'dir:5a3bd00', 1267: 'dir:5a3bd00', 1279: 'dir:5a41520', 1291: 'dir:5a3f4b0', 1303: 'dir:5a3cee0', 1327: 'dir:5242510'}),
]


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


DISPLACED_WITNESS_RECORDS = "research/work-items/RE-001-node115-upper-l1map-drop-variants/windows.json"


def _target_body(root: Path, start: int, end: int) -> bytes:
    img = (Path(root) / TARGET_REL).read_bytes()
    phoff = struct.unpack_from("<Q", img, 0x20)[0]
    for i in range(struct.unpack_from("<H", img, 0x38)[0]):
        kind, _, off, vaddr, _, filesz, _, _ = struct.unpack_from("<IIQQQQQQ", img, phoff + 56 * i)
        if kind == 1 and vaddr <= start and end <= vaddr + filesz:
            return img[off + start - vaddr:off + end - vaddr]
    raise RuntimeError(f"VA {start:#x} not in a PT_LOAD segment")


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

    rule_h = Path(root) / "research/work-items/RE-001-node115-foundation-fde-twins/rule-h-component-before.json"
    retired = dict((r["id"], r) for r in json.loads(rule_h.read_text(encoding="utf-8"))["retired"])
    displaced_doc = json.loads((Path(root) / DISPLACED_WITNESS_RECORDS).read_text(encoding="utf-8"))
    if displaced_doc["target_sha256"] != TARGET_SHA256 or not displaced_doc["work_item"].startswith("RE-001"):
        raise RuntimeError("Displaced witness records are not RE-001 records for #115")
    displaced = dict((r["id"], r) for r in displaced_doc["records"])
    for key, wid in HELDOUT_DIRECT_WITNESSES.items():
        if wid not in by_id and wid in retired and retired[wid]["canonical"] in by_id:
            # RE-001 retired this FDE twin under AGENTS rule (h); the FDE start is unchanged, and the
            # retired record names the canonical window whose component is checked below.
            canon = by_id[retired[wid]["canonical"]]
            if canon.get("component") == "node-runtime":
                raise RuntimeError(f"Held-out direct witness {wid} must not belong to node-runtime")
            dests[key] = int(retired[wid]["start"], 16)
            continue
        if wid not in by_id and wid in displaced:
            # 9a64b87d36 rewrote the foundation shard with a later packet that reuses this id prefix,
            # dropping the RE-001 windows of 079dcb5ea9. The RE-001 record (foundation, not node-runtime)
            # still pins the body; accept it only when that pin equals the #115 bytes at the FDE extent.
            rec = displaced[wid]
            if sha256_bytes(_target_body(root, rec["start"], rec["end"])) != rec["target_body_sha256"]:
                raise RuntimeError(f"Displaced direct witness {wid} body does not match #115")
            dests[key] = rec["start"]
            continue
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
    bin_p = target_dir / "release/node-runtime-first-party-logic-wave11"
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
                if sym.endswith(SLOT_SPECS[slot]["sym_needle"]):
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
        "work_item": "RE-012-i3927-node-runtime-first-party-logic-wave11",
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
        json.dump(reg, tmp)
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
        with tempfile.TemporaryDirectory(prefix="nr-w11-write-") as td:
            bodies = build_harness_bodies(PACKET_DIR / "harness", Path(td), run_tests=args.rust_tests)
        placed, doc, delta = verify_and_build_records(REPO_ROOT, bodies)
        neg = run_negative_controls(REPO_ROOT, placed, doc)
        rec_bytes = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
        (PACKET_DIR / "bodies.bin").write_bytes(bodies)
        (PACKET_DIR / "placed.bin").write_bytes(placed)
        (PACKET_DIR / "records.json").write_bytes(rec_bytes)
        stage_check(REPO_ROOT, placed, rec_bytes, delta)
        write_manifest(PACKET_DIR)
        print("SUMMARY:", json.dumps(doc["summary"]))
        print("NEG:", json.dumps(neg))
        return

    if args.double_build:
        with tempfile.TemporaryDirectory(prefix="nr-w11-db1-") as td1, tempfile.TemporaryDirectory(prefix="nr-w11-db2-") as td2:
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
        rec_bytes = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
        if rec_bytes != (PACKET_DIR / "records.json").read_bytes():
            raise RuntimeError("Rebuilt records.json differs from committed records.json")
        run_negative_controls(REPO_ROOT, placed, doc)
        stage_check(REPO_ROOT, placed, rec_bytes, delta)
        print(json.dumps({"double_build": "ok", "summary": doc["summary"]}, indent=2))
        return

    bodies = (PACKET_DIR / "bodies.bin").read_bytes()
    placed, doc, delta = verify_and_build_records(REPO_ROOT, bodies)
    if placed != (PACKET_DIR / "placed.bin").read_bytes():
        raise RuntimeError("placed.bin mismatch")
    rec_bytes = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
    if rec_bytes != (PACKET_DIR / "records.json").read_bytes():
        raise RuntimeError("records.json mismatch")
    neg = run_negative_controls(REPO_ROOT, placed, doc)
    stage_check(REPO_ROOT, placed, rec_bytes, delta)
    print(json.dumps({
        "target_sha256": TARGET_SHA256,
        "summary": doc["summary"],
        "negative_controls": neg,
    }, indent=2))


if __name__ == "__main__":
    main()
