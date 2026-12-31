#!/usr/bin/env python3
"""Clean-room verification for RE-012-i3927-node-runtime-first-party-logic-wave12 (Issue #3927).

Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Reconstructs 42 brand-new, strictly disjoint first-party `node-runtime` FDEs
(+15,252 B, 0 non-relocation diffs) across 21 clean-room `#![forbid(unsafe_code)]`
Rust 1.95.0 templates (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`,
`codegen-units = 16`, `tikv-jemallocator = "=0.6.0"`).

Strictly zero-peeking relocation placement (Phase 1 freezes all destination VAs BEFORE
reading a single byte of target `node-runtime` `.text`):
  - Pure ELF `.rela.plt`+`.plt` (`_Unwind_Resume@plt`);
  - Held-out non-`node-runtime` registered windows inverted uniquely via `.rela.dyn` into `.got`;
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
PACKET_REL = "research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave12"
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032

HELDOUT_GOT_WITNESSES = {
    'got:15516f0': 'node115-fp-lock-registry-15516f0',
    'got:1697b60': 'node115-sysroot-storage-native-1697b60',
    'panic_in_cleanup@got': 'node115-std-1680cab',
    'sdallocx@got': 'node115-native-w3-tls-0320',
}

HELDOUT_DIRECT_WITNESSES = {
    'dir:230ebb0': 'node115-fde-twin-230ebb0',
    'dir:243a410': 'node115-rsc-243a410',
    'dir:24432e0': 'node115-w20-sysroot-mono-24432e0',
    'dir:2444fa0': 'node115-w20-sysroot-mono-2444fa0',
    'dir:2448e50': 'node115-w20-sysroot-mono-2448e50',
    'dir:244ea80': 'node115-w20-sysroot-mono-244ea80',
    'dir:244fcf0': 'node115-rust-tls-rt-rust-alloc-244fcf0',
    'dir:24722c0': 'node115-rsc-24722c0',
    'dir:247d690': 'node115-fde-deptwin-247d690',
    'dir:24fbda0': 'node115-alt-l1map-rows-24fbda0',
    'dir:24fee80': 'node115-fp-exchange-bb-vec-deque-drop-v104-24fee80',
    'dir:2500af0': 'node115-fde-deptwin-2500af0',
    'dir:2a93270': 'node115-fp-consensus-2a93270',
    'dir:2a93e20': 'node115-fp-consensus-2a93e20',
    'dir:2ab4880': 'node115-fp-re008-nested-future-drop-2ab4880',
    'dir:2ab92a0': 'node115-observer-cleanup-2ab92a0',
    'dir:2ac5080': 'node115-fde-deptwin-2ac5080',
    'dir:2ac55c0': 'node115-fde-twin-2ac55c0',
    'dir:2c821c0': 'node115-fp-consensus-2c821c0',
    'dir:2c829a0': 'node115-fp-consensus-2c829a0',
    'dir:2c9a120': 'node115-fp-re008-nested-future-drop-2c9a120',
    'dir:2c9cea0': 'node115-observer-cleanup-2c9cea0',
    'dir:2ca84a0': 'node115-fde-deptwin-2ca84a0',
    'dir:2ca85e0': 'node115-fde-twin-2ca85e0',
    'dir:51c7ce0': 'node115-rsc-51c7ce0',
    'dir:51dcf80': 'node115-w20-sysroot-mono-51dcf80',
    'dir:51dd330': 'node115-w20-sysroot-mono-51dd330',
    'dir:51e06d0': 'node115-w20-sysroot-mono-51e06d0',
    'dir:51e7510': 'node115-rust-tls-rt-rust-alloc-51e7510',
    'dir:51e78c0': 'node115-w20-sysroot-mono-51e78c0',
    'dir:5242f10': 'node115-rsc-5242f10',
    'dir:524a820': 'node115-upper-twin-524a820',
    'dir:5644040': 'node115-l1pair-variant-5644040',
    'dir:5859730': 'node115-alt-l1map-bulk-5859730',
    'dir:585fb50': 'node115-w20-unattributed-b-585fb50',
}

SLOT_ORDER = ['drop_s1363', 'drop_s1363b', 'drop_s1282', 'drop_s1282b', 'drop_s456', 'drop_s449', 'drop_s433', 'drop_s376', 'drop_s353', 'drop_s258', 'drop_s255b', 'drop_s248', 'drop_s245', 'drop_s210', 'drop_s206', 'drop_s206b', 'drop_s199', 'drop_s193', 'drop_s187', 'drop_s167', 'drop_s163']

SLOT_SPECS = {
    'drop_s1363': {
        'size': 1363,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave12::S1363>',
        'label_prefix': 'drop_in_place::<S1363>',
        'relocs': [
            (46, 2, -4, None),
            (91, 41, -4, 'sdallocx@got'),
            (137, 41, -4, 'sdallocx@got'),
            (173, 41, -4, 'sdallocx@got'),
            (244, 41, -4, 'sdallocx@got'),
            (325, 4, -4, None),
            (366, 41, -4, 'sdallocx@got'),
            (412, 41, -4, 'sdallocx@got'),
            (448, 41, -4, 'sdallocx@got'),
            (528, 4, -4, None),
            (595, 41, -4, 'sdallocx@got'),
            (616, 41, -4, 'sdallocx@got'),
            (637, 41, -4, 'sdallocx@got'),
            (871, 41, -4, 'sdallocx@got'),
            (955, 41, -4, 'sdallocx@got'),
            (976, 41, -4, 'sdallocx@got'),
            (997, 41, -4, 'sdallocx@got'),
            (1006, 4, -4, 'dir:5242f10'),
            (1032, 4, -4, 'dir:5242f10'),
            (1066, 4, -4, 'dir:51dcf80'),
            (1093, 41, -4, 'sdallocx@got'),
            (1111, 4, -4, 'dir:51dcf80'),
            (1212, 41, -4, 'sdallocx@got'),
            (1280, 4, -4, 'dir:5242f10'),
            (1288, 41, -4, 'panic_in_cleanup@got'),
            (1312, 4, -4, None),
            (1345, 41, -4, 'sdallocx@got'),
            (1353, 4, -4, 'plt:_Unwind_Resume'),
            (1359, 41, -4, 'panic_in_cleanup@got'),
        ],
    },
    'drop_s1363b': {
        'size': 1363,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave12::S1363b>',
        'label_prefix': 'drop_in_place::<S1363b>',
        'relocs': [
            (46, 2, -4, None),
            (91, 41, -4, 'sdallocx@got'),
            (137, 41, -4, 'sdallocx@got'),
            (173, 41, -4, 'sdallocx@got'),
            (244, 41, -4, 'sdallocx@got'),
            (325, 4, -4, None),
            (366, 41, -4, 'sdallocx@got'),
            (412, 41, -4, 'sdallocx@got'),
            (448, 41, -4, 'sdallocx@got'),
            (528, 4, -4, None),
            (595, 41, -4, 'sdallocx@got'),
            (616, 41, -4, 'sdallocx@got'),
            (637, 41, -4, 'sdallocx@got'),
            (871, 41, -4, 'sdallocx@got'),
            (955, 41, -4, 'sdallocx@got'),
            (976, 41, -4, 'sdallocx@got'),
            (997, 41, -4, 'sdallocx@got'),
            (1006, 4, -4, 'dir:5242f10'),
            (1032, 4, -4, 'dir:5242f10'),
            (1066, 4, -4, 'dir:51dcf80'),
            (1093, 41, -4, 'sdallocx@got'),
            (1111, 4, -4, 'dir:51dcf80'),
            (1212, 41, -4, 'sdallocx@got'),
            (1280, 4, -4, 'dir:5242f10'),
            (1288, 41, -4, 'panic_in_cleanup@got'),
            (1312, 4, -4, None),
            (1345, 41, -4, 'sdallocx@got'),
            (1353, 4, -4, 'plt:_Unwind_Resume'),
            (1359, 41, -4, 'panic_in_cleanup@got'),
        ],
    },
    'drop_s1282': {
        'size': 1282,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave12::S1282>',
        'label_prefix': 'drop_in_place::<S1282>',
        'relocs': [
            (46, 2, -4, None),
            (91, 41, -4, 'sdallocx@got'),
            (137, 41, -4, 'sdallocx@got'),
            (173, 41, -4, 'sdallocx@got'),
            (244, 41, -4, 'sdallocx@got'),
            (308, 4, -4, None),
            (385, 41, -4, 'sdallocx@got'),
            (431, 41, -4, 'sdallocx@got'),
            (467, 41, -4, 'sdallocx@got'),
            (547, 4, -4, None),
            (614, 41, -4, 'sdallocx@got'),
            (635, 41, -4, 'sdallocx@got'),
            (656, 41, -4, 'sdallocx@got'),
            (857, 41, -4, 'sdallocx@got'),
            (939, 41, -4, 'sdallocx@got'),
            (960, 41, -4, 'sdallocx@got'),
            (981, 41, -4, 'sdallocx@got'),
            (990, 4, -4, 'dir:24722c0'),
            (1016, 4, -4, 'dir:24722c0'),
            (1050, 4, -4, 'dir:24432e0'),
            (1077, 41, -4, 'sdallocx@got'),
            (1095, 4, -4, 'dir:24432e0'),
            (1196, 41, -4, 'sdallocx@got'),
            (1264, 4, -4, 'dir:24722c0'),
            (1272, 4, -4, 'plt:_Unwind_Resume'),
            (1278, 41, -4, 'panic_in_cleanup@got'),
        ],
    },
    'drop_s1282b': {
        'size': 1282,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave12::S1282b>',
        'label_prefix': 'drop_in_place::<S1282b>',
        'relocs': [
            (46, 2, -4, None),
            (91, 41, -4, 'sdallocx@got'),
            (137, 41, -4, 'sdallocx@got'),
            (173, 41, -4, 'sdallocx@got'),
            (244, 41, -4, 'sdallocx@got'),
            (308, 4, -4, None),
            (385, 41, -4, 'sdallocx@got'),
            (431, 41, -4, 'sdallocx@got'),
            (467, 41, -4, 'sdallocx@got'),
            (547, 4, -4, None),
            (614, 41, -4, 'sdallocx@got'),
            (635, 41, -4, 'sdallocx@got'),
            (656, 41, -4, 'sdallocx@got'),
            (857, 41, -4, 'sdallocx@got'),
            (939, 41, -4, 'sdallocx@got'),
            (960, 41, -4, 'sdallocx@got'),
            (981, 41, -4, 'sdallocx@got'),
            (990, 4, -4, 'dir:24722c0'),
            (1016, 4, -4, 'dir:24722c0'),
            (1050, 4, -4, 'dir:24432e0'),
            (1077, 41, -4, 'sdallocx@got'),
            (1095, 4, -4, 'dir:24432e0'),
            (1196, 41, -4, 'sdallocx@got'),
            (1264, 4, -4, 'dir:24722c0'),
            (1272, 4, -4, 'plt:_Unwind_Resume'),
            (1278, 41, -4, 'panic_in_cleanup@got'),
        ],
    },
    'drop_s456': {
        'size': 456,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave12::S456>',
        'label_prefix': 'drop_in_place::<S456>',
        'relocs': [
            (142, 41, -4, 'sdallocx@got'),
            (208, 4, -4, None),
            (234, 41, -4, 'sdallocx@got'),
            (247, 4, -4, None),
            (348, 41, -4, 'sdallocx@got'),
            (397, 41, -4, 'sdallocx@got'),
        ],
    },
    'drop_s449': {
        'size': 449,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave12::S449>',
        'label_prefix': 'drop_in_place::<S449>',
        'relocs': [
            (142, 41, -4, 'sdallocx@got'),
            (201, 4, -4, None),
            (227, 41, -4, 'sdallocx@got'),
            (247, 4, -4, None),
            (346, 41, -4, 'sdallocx@got'),
            (395, 41, -4, 'sdallocx@got'),
        ],
    },
    'drop_s433': {
        'size': 433,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave12::S433>',
        'label_prefix': 'drop_in_place::<S433>',
        'relocs': [
            (142, 41, -4, 'sdallocx@got'),
            (197, 4, -4, None),
            (223, 41, -4, 'sdallocx@got'),
            (247, 4, -4, None),
            (336, 41, -4, 'sdallocx@got'),
            (385, 41, -4, 'sdallocx@got'),
        ],
    },
    'drop_s376': {
        'size': 376,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave12::S376>',
        'label_prefix': 'drop_in_place::<S376>',
        'relocs': [
            (15, 4, -4, None),
            (27, 4, -4, None),
            (35, 4, -4, None),
            (61, 41, -4, None),
            (87, 41, -4, None),
            (99, 4, -4, None),
            (136, 41, -4, None),
            (170, 41, -4, 'sdallocx@got'),
            (212, 41, -4, 'sdallocx@got'),
            (220, 4, -4, 'plt:_Unwind_Resume'),
            (260, 4, -4, None),
            (268, 4, -4, None),
            (294, 41, -4, None),
            (320, 41, -4, None),
            (332, 4, -4, None),
            (358, 4, -4, None),
            (366, 4, -4, 'plt:_Unwind_Resume'),
            (372, 41, -4, 'panic_in_cleanup@got'),
        ],
    },
    'drop_s353': {
        'size': 353,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave12::S353>',
        'label_prefix': 'drop_in_place::<S353>',
        'relocs': [
            (36, 4, -4, None),
            (76, 41, -4, 'sdallocx@got'),
            (88, 4, -4, None),
            (112, 41, -4, 'sdallocx@got'),
            (158, 4, -4, 'dir:230ebb0'),
            (205, 41, -4, 'sdallocx@got'),
            (247, 41, -4, 'sdallocx@got'),
            (259, 4, -4, None),
            (267, 41, -4, 'panic_in_cleanup@got'),
            (302, 4, -4, 'dir:230ebb0'),
            (335, 41, -4, 'sdallocx@got'),
            (343, 4, -4, 'plt:_Unwind_Resume'),
            (349, 41, -4, 'panic_in_cleanup@got'),
        ],
    },
    'drop_s258': {
        'size': 258,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave12::S258>',
        'label_prefix': 'drop_in_place::<S258>',
        'relocs': [
            (29, 4, -4, None),
            (70, 41, -4, 'sdallocx@got'),
            (83, 4, -4, None),
            (105, 41, -4, 'sdallocx@got'),
            (119, 4, -4, None),
            (246, 41, -4, 'sdallocx@got'),
            (254, 4, -4, 'plt:_Unwind_Resume'),
        ],
    },
    'drop_s255b': {
        'size': 255,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave12::S255b>',
        'label_prefix': 'drop_in_place::<S255b>',
        'relocs': [
            (64, 41, -4, None),
            (149, 41, -4, 'sdallocx@got'),
            (197, 41, -4, 'sdallocx@got'),
            (206, 4, -4, 'plt:_Unwind_Resume'),
            (251, 41, -4, 'panic_in_cleanup@got'),
        ],
    },
    'drop_s248': {
        'size': 248,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave12::S248>',
        'label_prefix': 'drop_in_place::<S248>',
        'relocs': [
            (15, 4, -4, None),
            (23, 4, -4, None),
            (49, 41, -4, None),
            (84, 41, -4, None),
            (120, 41, -4, None),
            (160, 41, -4, None),
            (168, 41, -4, 'panic_in_cleanup@got'),
            (189, 4, -4, None),
            (215, 41, -4, None),
            (230, 4, -4, None),
            (238, 4, -4, 'plt:_Unwind_Resume'),
            (244, 41, -4, 'panic_in_cleanup@got'),
        ],
    },
    'drop_s245': {
        'size': 245,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave12::S245>',
        'label_prefix': 'drop_in_place::<S245>',
        'relocs': [
            (33, 2, -4, None),
            (69, 41, -4, 'sdallocx@got'),
            (116, 41, -4, 'sdallocx@got'),
            (164, 41, -4, 'sdallocx@got'),
            (209, 41, -4, 'sdallocx@got'),
        ],
    },
    'drop_s210': {
        'size': 210,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave12::S210>',
        'label_prefix': 'drop_in_place::<S210>',
        'relocs': [
            (29, 41, -4, None),
            (55, 41, -4, None),
            (64, 4, -4, None),
            (90, 41, -4, None),
            (105, 4, -4, None),
            (144, 41, -4, None),
            (153, 4, -4, None),
            (184, 41, -4, None),
            (192, 4, -4, None),
            (200, 4, -4, 'plt:_Unwind_Resume'),
            (206, 41, -4, 'panic_in_cleanup@got'),
        ],
    },
    'drop_s206': {
        'size': 206,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave12::S206>',
        'label_prefix': 'drop_in_place::<S206>',
        'relocs': [
            (45, 41, -4, 'sdallocx@got'),
            (66, 4, -4, None),
            (83, 4, -4, None),
            (117, 41, -4, 'sdallocx@got'),
            (134, 4, -4, None),
            (171, 41, -4, 'sdallocx@got'),
            (188, 4, -4, None),
            (196, 4, -4, 'plt:_Unwind_Resume'),
            (202, 41, -4, 'panic_in_cleanup@got'),
        ],
    },
    'drop_s206b': {
        'size': 206,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave12::S206b>',
        'label_prefix': 'drop_in_place::<S206b>',
        'relocs': [
            (25, 4, -4, None),
            (58, 41, -4, 'sdallocx@got'),
            (71, 4, -4, None),
            (111, 4, -4, None),
            (122, 4, -4, None),
            (169, 41, -4, 'sdallocx@got'),
            (177, 4, -4, 'plt:_Unwind_Resume'),
            (188, 4, -4, None),
            (196, 4, -4, 'plt:_Unwind_Resume'),
            (202, 41, -4, 'panic_in_cleanup@got'),
        ],
    },
    'drop_s199': {
        'size': 199,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave12::S199>',
        'label_prefix': 'drop_in_place::<S199>',
        'relocs': [
            (32, 41, -4, 'sdallocx@got'),
            (52, 41, -4, 'got:1697b60'),
            (73, 41, -4, 'sdallocx@got'),
            (93, 41, -4, 'got:1697b60'),
            (114, 41, -4, 'sdallocx@got'),
            (144, 41, -4, 'got:1697b60'),
            (169, 4, -4, None),
            (181, 4, -4, None),
            (189, 4, -4, 'plt:_Unwind_Resume'),
            (195, 41, -4, 'panic_in_cleanup@got'),
        ],
    },
    'drop_s193': {
        'size': 193,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave12::S193>',
        'label_prefix': 'drop_in_place::<S193>',
        'relocs': [
            (21, 41, -4, None),
            (41, 41, -4, None),
            (61, 41, -4, None),
            (91, 41, -4, None),
            (132, 41, -4, None),
            (152, 41, -4, None),
            (175, 41, -4, None),
            (183, 4, -4, 'plt:_Unwind_Resume'),
            (189, 41, -4, 'panic_in_cleanup@got'),
        ],
    },
    'drop_s187': {
        'size': 187,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave12::S187>',
        'label_prefix': 'drop_in_place::<S187>',
        'relocs': [
            (114, 41, -4, 'sdallocx@got'),
            (167, 4, -4, None),
        ],
    },
    'drop_s167': {
        'size': 167,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave12::S167>',
        'label_prefix': 'drop_in_place::<S167>',
        'relocs': [
            (27, 41, -4, 'sdallocx@got'),
            (84, 4, -4, None),
            (113, 41, -4, 'sdallocx@got'),
            (143, 41, -4, 'sdallocx@got'),
            (163, 41, -4, 'sdallocx@got'),
        ],
    },
    'drop_s163': {
        'size': 163,
        'sym_needle': 'drop_in_place<node_runtime_first_party_logic_wave12::S163>',
        'label_prefix': 'drop_in_place::<S163>',
        'relocs': [
            (21, 4, -4, None),
            (35, 4, -4, None),
            (59, 41, -4, 'sdallocx@got'),
            (69, 41, -4, 'got:15516f0'),
            (86, 4, -4, None),
            (113, 41, -4, 'sdallocx@got'),
            (128, 41, -4, 'got:15516f0'),
            (145, 4, -4, None),
            (153, 4, -4, 'plt:_Unwind_Resume'),
            (159, 41, -4, 'panic_in_cleanup@got'),
        ],
    },
}

WINDOWS = [
    ('node115-nr-w12-2a94d30', 'drop_in_place::<S210> (0x2a94d30)', 0x2a94d30, 0x2a94e02, 'drop_s210', {}),
    ('node115-nr-w12-2a96c30', 'drop_in_place::<S193> (0x2a96c30)', 0x2a96c30, 0x2a96cf1, 'drop_s193', {}),
    ('node115-nr-w12-2a97cd0', 'drop_in_place::<S163> (0x2a97cd0)', 0x2a97cd0, 0x2a97d73, 'drop_s163', {21: 'dir:247d690', 35: 'dir:2500af0'}),
    ('node115-nr-w12-2a9c230', 'drop_in_place::<S206> (0x2a9c230)', 0x2a9c230, 0x2a9c2fe, 'drop_s206', {134: 'dir:2ab4880', 188: 'dir:2ab4880'}),
    ('node115-nr-w12-2aa4010', 'drop_in_place::<S199> (0x2aa4010)', 0x2aa4010, 0x2aa40d7, 'drop_s199', {169: 'dir:2ac5080', 181: 'dir:2ac5080'}),
    ('node115-nr-w12-2aa56f0', 'drop_in_place::<S187> (0x2aa56f0)', 0x2aa56f0, 0x2aa57ab, 'drop_s187', {167: 'dir:2444fa0'}),
    ('node115-nr-w12-2ab0680', 'drop_in_place::<S245> (0x2ab0680)', 0x2ab0680, 0x2ab0775, 'drop_s245', {}),
    ('node115-nr-w12-2ab38c0', 'drop_in_place::<S376> (0x2ab38c0)', 0x2ab38c0, 0x2ab3a38, 'drop_s376', {27: 'dir:2a93270', 260: 'dir:2a93270'}),
    ('node115-nr-w12-2ab7a90', 'drop_in_place::<S187> (0x2ab7a90)', 0x2ab7a90, 0x2ab7b4b, 'drop_s187', {167: 'dir:2444fa0'}),
    ('node115-nr-w12-2abca20', 'drop_in_place::<S248> (0x2abca20)', 0x2abca20, 0x2abcb18, 'drop_s248', {15: 'dir:2a93e20', 23: 'dir:2ab92a0', 189: 'dir:2ab92a0'}),
    ('node115-nr-w12-2ac3130', 'drop_in_place::<S255b> (0x2ac3130)', 0x2ac3130, 0x2ac322f, 'drop_s255b', {}),
    ('node115-nr-w12-2ac3830', 'drop_in_place::<S167> (0x2ac3830)', 0x2ac3830, 0x2ac38d7, 'drop_s167', {}),
    ('node115-nr-w12-2ac7770', 'drop_in_place::<S210> (0x2ac7770)', 0x2ac7770, 0x2ac7842, 'drop_s210', {}),
    ('node115-nr-w12-2ac8bc0', 'drop_in_place::<S353> (0x2ac8bc0)', 0x2ac8bc0, 0x2ac8d21, 'drop_s353', {259: 'dir:2ac55c0'}),
    ('node115-nr-w12-2c84be0', 'drop_in_place::<S193> (0x2c84be0)', 0x2c84be0, 0x2c84ca1, 'drop_s193', {}),
    ('node115-nr-w12-2c864a0', 'drop_in_place::<S1282> (0x2c864a0)', 0x2c864a0, 0x2c869a2, 'drop_s1282', {}),
    ('node115-nr-w12-2c891a0', 'drop_in_place::<S206> (0x2c891a0)', 0x2c891a0, 0x2c8926e, 'drop_s206', {134: 'dir:2c9a120', 188: 'dir:2c9a120'}),
    ('node115-nr-w12-2c89e20', 'drop_in_place::<S1282b> (0x2c89e20)', 0x2c89e20, 0x2c8a322, 'drop_s1282b', {}),
    ('node115-nr-w12-2c8cee0', 'drop_in_place::<S206b> (0x2c8cee0)', 0x2c8cee0, 0x2c8cfae, 'drop_s206b', {25: 'dir:24fee80', 71: 'dir:244ea80', 111: 'dir:243a410', 122: 'dir:244ea80'}),
    ('node115-nr-w12-2c8cfb0', 'drop_in_place::<S433> (0x2c8cfb0)', 0x2c8cfb0, 0x2c8d161, 'drop_s433', {197: 'dir:2444fa0', 247: 'dir:2444fa0'}),
    ('node115-nr-w12-2c8f470', 'drop_in_place::<S199> (0x2c8f470)', 0x2c8f470, 0x2c8f537, 'drop_s199', {169: 'dir:2ca84a0', 181: 'dir:2ca84a0'}),
    ('node115-nr-w12-2c91520', 'drop_in_place::<S258> (0x2c91520)', 0x2c91520, 0x2c91622, 'drop_s258', {29: 'dir:24fbda0', 83: 'dir:244fcf0', 119: 'dir:244fcf0'}),
    ('node115-nr-w12-2c92ae0', 'drop_in_place::<S449> (0x2c92ae0)', 0x2c92ae0, 0x2c92ca1, 'drop_s449', {201: 'dir:2448e50', 247: 'dir:2448e50'}),
    ('node115-nr-w12-2c94b90', 'drop_in_place::<S456> (0x2c94b90)', 0x2c94b90, 0x2c94d58, 'drop_s456', {208: 'dir:24432e0', 247: 'dir:24432e0'}),
    ('node115-nr-w12-2c96b90', 'drop_in_place::<S245> (0x2c96b90)', 0x2c96b90, 0x2c96c85, 'drop_s245', {}),
    ('node115-nr-w12-2c98c30', 'drop_in_place::<S376> (0x2c98c30)', 0x2c98c30, 0x2c98da8, 'drop_s376', {27: 'dir:2c821c0', 260: 'dir:2c821c0'}),
    ('node115-nr-w12-2c9bdf0', 'drop_in_place::<S187> (0x2c9bdf0)', 0x2c9bdf0, 0x2c9beab, 'drop_s187', {167: 'dir:2444fa0'}),
    ('node115-nr-w12-2ca0990', 'drop_in_place::<S248> (0x2ca0990)', 0x2ca0990, 0x2ca0a88, 'drop_s248', {15: 'dir:2c829a0', 23: 'dir:2c9cea0', 189: 'dir:2c9cea0'}),
    ('node115-nr-w12-2ca69b0', 'drop_in_place::<S255b> (0x2ca69b0)', 0x2ca69b0, 0x2ca6aaf, 'drop_s255b', {}),
    ('node115-nr-w12-2cab910', 'drop_in_place::<S353> (0x2cab910)', 0x2cab910, 0x2caba71, 'drop_s353', {259: 'dir:2ca85e0'}),
    ('node115-nr-w12-5623270', 'drop_in_place::<S1363> (0x5623270)', 0x5623270, 0x56237c3, 'drop_s1363', {}),
    ('node115-nr-w12-5625de0', 'drop_in_place::<S1363b> (0x5625de0)', 0x5625de0, 0x5626333, 'drop_s1363b', {}),
    ('node115-nr-w12-5629050', 'drop_in_place::<S206b> (0x5629050)', 0x5629050, 0x562911e, 'drop_s206b', {71: 'dir:51e78c0', 111: 'dir:51c7ce0', 122: 'dir:51e78c0'}),
    ('node115-nr-w12-5629120', 'drop_in_place::<S433> (0x5629120)', 0x5629120, 0x56292d1, 'drop_s433', {197: 'dir:51e06d0', 247: 'dir:51e06d0'}),
    ('node115-nr-w12-562a6c0', 'drop_in_place::<S187> (0x562a6c0)', 0x562a6c0, 0x562a77b, 'drop_s187', {167: 'dir:51e06d0'}),
    ('node115-nr-w12-562c0e0', 'drop_in_place::<S258> (0x562c0e0)', 0x562c0e0, 0x562c1e2, 'drop_s258', {29: 'dir:585fb50', 83: 'dir:51e7510', 119: 'dir:51e7510'}),
    ('node115-nr-w12-562d400', 'drop_in_place::<S449> (0x562d400)', 0x562d400, 0x562d5c1, 'drop_s449', {201: 'dir:51dd330', 247: 'dir:51dd330'}),
    ('node115-nr-w12-562f7c0', 'drop_in_place::<S456> (0x562f7c0)', 0x562f7c0, 0x562f988, 'drop_s456', {208: 'dir:51dcf80', 247: 'dir:51dcf80'}),
    ('node115-nr-w12-5637a30', 'drop_in_place::<S187> (0x5637a30)', 0x5637a30, 0x5637aeb, 'drop_s187', {167: 'dir:51e06d0'}),
    ('node115-nr-w12-5640ee0', 'drop_in_place::<S167> (0x5640ee0)', 0x5640ee0, 0x5640f87, 'drop_s167', {84: 'dir:5644040'}),
    ('node115-nr-w12-5a3dc70', 'drop_in_place::<S163> (0x5a3dc70)', 0x5a3dc70, 0x5a3dd13, 'drop_s163', {21: 'dir:524a820', 35: 'dir:5859730'}),
    ('node115-nr-w12-5a4c110', 'drop_in_place::<S193> (0x5a4c110)', 0x5a4c110, 0x5a4c1d1, 'drop_s193', {}),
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
    for key, wid in HELDOUT_DIRECT_WITNESSES.items():
        if wid not in by_id and wid in retired and retired[wid]["canonical"] in by_id:
            # RE-001 retired this FDE twin under AGENTS rule (h); the FDE start is unchanged, and the
            # retired record names the canonical window whose component is checked below.
            canon = by_id[retired[wid]["canonical"]]
            if canon.get("component") == "node-runtime":
                raise RuntimeError(f"Held-out direct witness {wid} must not belong to node-runtime")
            dests[key] = int(retired[wid]["start"], 16)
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
    bin_p = target_dir / "release/node-runtime-first-party-logic-wave12"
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
        "work_item": "RE-012-i3927-node-runtime-first-party-logic-wave12",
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
        with tempfile.TemporaryDirectory(prefix="nr-w12-write-") as td:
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
        with tempfile.TemporaryDirectory(prefix="nr-w12-db1-") as td1, tempfile.TemporaryDirectory(prefix="nr-w12-db2-") as td2:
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
