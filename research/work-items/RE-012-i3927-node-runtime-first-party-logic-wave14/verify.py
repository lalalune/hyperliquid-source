#!/usr/bin/env python3
"""Clean-room verification for RE-012-i3927-node-runtime-first-party-logic-wave14 (Issue #3927).

Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Reconstructs 11 brand-new, strictly disjoint first-party `node-runtime` FDEs
(+9,438 B, 0 non-relocation diffs) across 10 clean-room `#![forbid(unsafe_code)]`
Rust 1.95.0 templates (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`,
`codegen-units = 16`, 100% offline path-vendored dependencies with 0 `crates.io` registry entries).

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
PACKET_REL = "research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave14"
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032

HELDOUT_GOT_WITNESSES = {
    "got:141e251": "node115-reserve-failure-141e251",
    "got:141e264": "node115-std-141e264",
    "got:141e3a0": "node115-thinlto-141e3a0",
    "got:1457050": "node115-rateconfig-1457050",
    "got:1562120": "node115-fp-sampler-1562120",
    "got:1680cab": "node115-std-1680cab",
    "got:5bb5650": "node115-thinlto-5bb5650",
    "got:5bb59d0": "node115-timed-acquire-5bb59d0",
    "got:5c87d50": "node115-std-5c87d50",
    "got:6355830": "node115-native-w3-tls-0315",
    "got:635a7a0": "node115-native-w3-tls-0318",
    "got:635de30": "node115-native-w3-tls-0320"
}

HELDOUT_DIRECT_WITNESSES = {
    "dir:15b1300": "node115-fde-twin-15b1300",
    "dir:2ab4880": "node115-fp-re008-nested-future-drop-2ab4880",
    "dir:5245460": "node115-rsc-5245460",
    "dir:5b15bb0": "node115-w20-unattributed-b-5b15bb0",
    "dir:5b1f750": "node115-fp-abci-round-outcome-5b1f750",
    "dir:5b232a0": "node115-foundation-zip-5b232a0",
    "dir:5c84210": "node115-std-5c84210",
    "dir:5c842e0": "node115-std-5c842e0"
}

SLOT_ORDER = [
    "wrap_98",
    "drop_vec_item304",
    "from_iter_item48",
    "connections_new_607",
    "compute_write_1124_a",
    "compute_write_1124_b",
    "compute_write_w1201",
    "compute_write_w1344a",
    "compute_write_w1344b",
    "compute_write_w1410"
]

SLOT_SPECS = {
    'wrap_98': {
        'size': 98,
        'sym_needle': 'node_runtime_first_party_logic_wave14::wrap_98',
        'relocs': [
            (23, 41, -4, 'got:1457050'),
            (35, 2, -4, None),
            (45, 4, -4, 'dir:15b1300'),
            (88, 4, -4, 'plt:_Unwind_Resume'),
            (94, 41, -4, 'got:1680cab'),
        ],
    },
    'drop_vec_item304': {
        'size': 241,
        'sym_needle': 'node_runtime_first_party_logic_wave14::drop_vec_item304_caller',
        'relocs': [
            (48, 4, -4, None),
            (67, 4, -4, 'dir:5b232a0'),
            (109, 41, -4, 'got:635de30'),
            (139, 4, -4, 'dir:5b232a0'),
            (147, 41, -4, 'got:1680cab'),
            (192, 4, -4, 'dir:5b1f750'),
            (223, 41, -4, 'got:635de30'),
            (231, 4, -4, 'plt:_Unwind_Resume'),
            (237, 41, -4, 'got:1680cab'),
        ],
    },
    'from_iter_item48': {
        'size': 438,
        'sym_needle': 'alloc::boxed::iter::<impl core::iter::traits::collect::FromIterator<I> for alloc::boxed::Box<[I]>>::from_iter',
        'relocs': [
            (64, 41, -4, 'got:141e264'),
            (84, 41, -4, 'got:6355830'),
            (169, 41, -4, 'got:635de30'),
            (350, 41, -4, 'got:635a7a0'),
            (369, 41, -4, 'got:141e264'),
            (407, 41, -4, 'got:141e264'),
            (420, 4, -4, 'dir:5b15bb0'),
            (428, 4, -4, 'plt:_Unwind_Resume'),
            (434, 41, -4, 'got:1680cab'),
        ],
    },
    'connections_new_607': {
        'size': 607,
        'sym_needle': 'node_runtime_first_party_logic_wave14::connections_new_607',
        'relocs': [
            (86, 41, -4, 'got:6355830'),
            (145, 2, -4, None),
            (160, 41, -4, None),
            (175, 2, -4, None),
            (194, 41, -4, 'got:141e3a0'),
            (232, 41, -4, None),
            (255, 41, -4, None),
            (316, 41, -4, 'got:6355830'),
            (343, 41, -4, None),
            (395, 41, -4, 'got:635de30'),
            (432, 41, -4, 'got:141e251'),
            (450, 41, -4, 'got:141e251'),
            (479, 4, -4, 'dir:2ab4880'),
            (501, 41, -4, 'got:635de30'),
            (518, 41, -4, None),
            (526, 41, -4, 'got:1680cab'),
            (539, 4, -4, None),
            (561, 41, -4, None),
            (583, 41, -4, None),
            (591, 4, -4, 'plt:_Unwind_Resume'),
            (597, 41, -4, 'got:1680cab'),
            (603, 41, -4, 'got:1680cab'),
        ],
    },
    'compute_write_1124_a': {
        'size': 1124,
        'sym_needle': 'node_runtime_first_party_logic_wave14::compute_write_1124_a',
        'relocs': [
            (33, 4, -4, 'dir:5c842e0'),
            (97, 41, -4, None),
            (112, 4, -4, 'dir:5c842e0'),
            (158, 4, -4, 'dir:5c84210'),
            (267, 4, -4, 'dir:5c842e0'),
            (311, 4, -4, 'dir:5c84210'),
            (350, 2, -4, None),
            (358, 2, -4, None),
            (378, 2, -4, None),
            (390, 2, -4, None),
            (412, 2, -4, None),
            (417, 4, -4, None),
            (447, 4, -4, 'dir:5c842e0'),
            (489, 4, -4, 'dir:5c84210'),
            (512, 2, -4, None),
            (544, 2, -4, None),
            (552, 2, -4, None),
            (572, 2, -4, None),
            (584, 2, -4, None),
            (621, 41, -4, 'got:1562120'),
            (675, 41, -4, None),
            (713, 2, -4, None),
            (722, 41, -4, None),
            (761, 2, -4, None),
            (797, 41, -4, None),
            (816, 41, -4, None),
            (835, 41, -4, 'got:5bb59d0'),
            (861, 2, -4, None),
            (868, 2, -4, None),
            (884, 41, -4, 'got:5c87d50'),
            (914, 41, -4, 'got:5bb5650'),
            (937, 2, -4, None),
            (955, 2, -4, None),
            (972, 2, -4, None),
            (979, 2, -4, None),
            (986, 2, -4, None),
            (1002, 41, -4, 'got:5c87d50'),
            (1032, 41, -4, 'got:5bb5650'),
            (1040, 41, -4, 'got:1680cab'),
            (1068, 41, -4, None),
            (1076, 41, -4, 'got:1680cab'),
            (1101, 4, -4, 'plt:_Unwind_Resume'),
            (1112, 41, -4, None),
            (1120, 41, -4, 'got:1680cab'),
        ],
    },
    'compute_write_1124_b': {
        'size': 1124,
        'sym_needle': 'node_runtime_first_party_logic_wave14::compute_write_1124_b',
        'relocs': [
            (33, 4, -4, 'dir:5c842e0'),
            (97, 41, -4, None),
            (112, 4, -4, 'dir:5c842e0'),
            (158, 4, -4, 'dir:5c84210'),
            (267, 4, -4, 'dir:5c842e0'),
            (311, 4, -4, 'dir:5c84210'),
            (350, 2, -4, None),
            (358, 2, -4, None),
            (378, 2, -4, None),
            (390, 2, -4, None),
            (412, 2, -4, None),
            (417, 4, -4, None),
            (447, 4, -4, 'dir:5c842e0'),
            (489, 4, -4, 'dir:5c84210'),
            (512, 2, -4, None),
            (544, 2, -4, None),
            (552, 2, -4, None),
            (572, 2, -4, None),
            (584, 2, -4, None),
            (621, 41, -4, 'got:1562120'),
            (675, 41, -4, None),
            (713, 2, -4, None),
            (722, 41, -4, None),
            (761, 2, -4, None),
            (797, 41, -4, None),
            (816, 41, -4, None),
            (835, 41, -4, 'got:5bb59d0'),
            (861, 2, -4, None),
            (868, 2, -4, None),
            (884, 41, -4, 'got:5c87d50'),
            (914, 41, -4, 'got:5bb5650'),
            (937, 2, -4, None),
            (955, 2, -4, None),
            (972, 2, -4, None),
            (979, 2, -4, None),
            (986, 2, -4, None),
            (1002, 41, -4, 'got:5c87d50'),
            (1032, 41, -4, 'got:5bb5650'),
            (1040, 41, -4, 'got:1680cab'),
            (1068, 41, -4, None),
            (1076, 41, -4, 'got:1680cab'),
            (1101, 4, -4, 'plt:_Unwind_Resume'),
            (1112, 41, -4, None),
            (1120, 41, -4, 'got:1680cab'),
        ],
    },
    'compute_write_w1201': {
        'size': 1201,
        'sym_needle': 'node_runtime_first_party_logic_wave14::invoke_w1201',
        'relocs': [
            (54, 4, -4, 'dir:5c842e0'),
            (114, 41, -4, None),
            (129, 4, -4, 'dir:5c842e0'),
            (180, 4, -4, 'dir:5c84210'),
            (289, 4, -4, 'dir:5c842e0'),
            (333, 4, -4, 'dir:5c84210'),
            (372, 2, -4, None),
            (380, 2, -4, None),
            (400, 2, -4, None),
            (412, 2, -4, None),
            (471, 4, -4, None),
            (499, 4, -4, 'dir:5c842e0'),
            (538, 4, -4, 'dir:5c84210'),
            (561, 2, -4, None),
            (594, 2, -4, None),
            (602, 2, -4, None),
            (622, 2, -4, None),
            (634, 2, -4, None),
            (673, 41, -4, 'got:1562120'),
            (729, 41, -4, None),
            (768, 2, -4, None),
            (777, 41, -4, None),
            (816, 2, -4, None),
            (850, 41, -4, None),
            (869, 41, -4, None),
            (888, 41, -4, 'got:5bb59d0'),
            (919, 2, -4, None),
            (926, 2, -4, None),
            (942, 41, -4, 'got:5c87d50'),
            (972, 41, -4, 'got:5bb5650'),
            (996, 2, -4, None),
            (1014, 2, -4, None),
            (1036, 2, -4, None),
            (1043, 2, -4, None),
            (1050, 2, -4, None),
            (1066, 41, -4, 'got:5c87d50'),
            (1096, 41, -4, 'got:5bb5650'),
            (1104, 41, -4, 'got:1680cab'),
            (1132, 41, -4, None),
            (1140, 41, -4, 'got:1680cab'),
            (1168, 41, -4, None),
            (1183, 4, -4, None),
            (1191, 4, -4, 'plt:_Unwind_Resume'),
            (1197, 41, -4, 'got:1680cab'),
        ],
    },
    'compute_write_w1344a': {
        'size': 1344,
        'sym_needle': 'node_runtime_first_party_logic_wave14::invoke_w1344a',
        'relocs': [
            (65, 4, -4, 'dir:5c842e0'),
            (125, 41, -4, None),
            (140, 4, -4, 'dir:5c842e0'),
            (191, 4, -4, 'dir:5c84210'),
            (300, 4, -4, 'dir:5c842e0'),
            (344, 4, -4, 'dir:5c84210'),
            (369, 2, -4, None),
            (416, 2, -4, None),
            (424, 2, -4, None),
            (444, 2, -4, None),
            (456, 2, -4, None),
            (508, 41, -4, None),
            (532, 41, -4, 'got:635de30'),
            (591, 4, -4, 'dir:5c842e0'),
            (633, 4, -4, 'dir:5c84210'),
            (656, 2, -4, None),
            (689, 2, -4, None),
            (697, 2, -4, None),
            (717, 2, -4, None),
            (729, 2, -4, None),
            (768, 41, -4, 'got:1562120'),
            (825, 41, -4, None),
            (865, 2, -4, None),
            (874, 41, -4, None),
            (913, 2, -4, None),
            (947, 41, -4, None),
            (966, 41, -4, None),
            (985, 41, -4, 'got:5bb59d0'),
            (1011, 2, -4, None),
            (1018, 2, -4, None),
            (1034, 41, -4, 'got:5c87d50'),
            (1064, 41, -4, 'got:5bb5650'),
            (1088, 2, -4, None),
            (1106, 2, -4, None),
            (1123, 2, -4, None),
            (1130, 2, -4, None),
            (1137, 2, -4, None),
            (1153, 41, -4, 'got:5c87d50'),
            (1185, 41, -4, 'got:635de30'),
            (1241, 41, -4, None),
            (1249, 41, -4, 'got:1680cab'),
            (1275, 41, -4, 'got:5bb5650'),
            (1283, 41, -4, 'got:1680cab'),
            (1311, 41, -4, None),
            (1326, 4, -4, None),
            (1334, 4, -4, 'plt:_Unwind_Resume'),
            (1340, 41, -4, 'got:1680cab'),
        ],
    },
    'compute_write_w1344b': {
        'size': 1344,
        'sym_needle': 'node_runtime_first_party_logic_wave14::invoke_w1344b',
        'relocs': [
            (84, 4, -4, 'dir:5c842e0'),
            (144, 41, -4, None),
            (159, 4, -4, 'dir:5c842e0'),
            (210, 4, -4, 'dir:5c84210'),
            (319, 4, -4, 'dir:5c842e0'),
            (363, 4, -4, 'dir:5c84210'),
            (402, 2, -4, None),
            (410, 2, -4, None),
            (430, 2, -4, None),
            (442, 2, -4, None),
            (484, 4, -4, 'dir:5245460'),
            (511, 41, -4, 'got:635de30'),
            (589, 4, -4, 'dir:5c842e0'),
            (631, 4, -4, 'dir:5c84210'),
            (654, 2, -4, None),
            (687, 2, -4, None),
            (695, 2, -4, None),
            (715, 2, -4, None),
            (727, 2, -4, None),
            (766, 41, -4, 'got:1562120'),
            (822, 41, -4, None),
            (861, 2, -4, None),
            (870, 41, -4, None),
            (909, 2, -4, None),
            (946, 41, -4, None),
            (965, 41, -4, None),
            (984, 41, -4, 'got:5bb59d0'),
            (1010, 2, -4, None),
            (1017, 2, -4, None),
            (1033, 41, -4, 'got:5c87d50'),
            (1063, 41, -4, 'got:5bb5650'),
            (1087, 2, -4, None),
            (1105, 2, -4, None),
            (1122, 2, -4, None),
            (1129, 2, -4, None),
            (1136, 2, -4, None),
            (1152, 41, -4, 'got:5c87d50'),
            (1186, 41, -4, 'got:5bb5650'),
            (1197, 41, -4, 'got:1680cab'),
            (1275, 41, -4, None),
            (1283, 41, -4, 'got:1680cab'),
            (1311, 41, -4, None),
            (1326, 4, -4, None),
            (1334, 4, -4, 'plt:_Unwind_Resume'),
            (1340, 41, -4, 'got:1680cab'),
        ],
    },
    'compute_write_w1410': {
        'size': 1410,
        'sym_needle': 'node_runtime_first_party_logic_wave14::invoke_w1410',
        'relocs': [
            (120, 4, -4, 'dir:5c842e0'),
            (180, 41, -4, None),
            (195, 4, -4, 'dir:5c842e0'),
            (246, 4, -4, 'dir:5c84210'),
            (355, 4, -4, 'dir:5c842e0'),
            (399, 4, -4, 'dir:5c84210'),
            (438, 2, -4, None),
            (446, 2, -4, None),
            (466, 2, -4, None),
            (478, 2, -4, None),
            (501, 4, -4, None),
            (617, 4, -4, 'dir:5c842e0'),
            (659, 4, -4, 'dir:5c84210'),
            (682, 2, -4, None),
            (715, 2, -4, None),
            (723, 2, -4, None),
            (743, 2, -4, None),
            (755, 2, -4, None),
            (794, 41, -4, 'got:1562120'),
            (850, 41, -4, None),
            (889, 2, -4, None),
            (898, 41, -4, None),
            (937, 2, -4, None),
            (974, 41, -4, None),
            (993, 41, -4, None),
            (1012, 41, -4, 'got:5bb59d0'),
            (1038, 2, -4, None),
            (1045, 2, -4, None),
            (1061, 41, -4, 'got:5c87d50'),
            (1091, 41, -4, 'got:5bb5650'),
            (1115, 2, -4, None),
            (1133, 2, -4, None),
            (1150, 2, -4, None),
            (1157, 2, -4, None),
            (1164, 2, -4, None),
            (1180, 41, -4, 'got:5c87d50'),
            (1214, 41, -4, 'got:5bb5650'),
            (1225, 41, -4, 'got:1680cab'),
            (1341, 41, -4, None),
            (1349, 41, -4, 'got:1680cab'),
            (1377, 41, -4, None),
            (1392, 4, -4, None),
            (1400, 4, -4, 'plt:_Unwind_Resume'),
            (1406, 41, -4, 'got:1680cab'),
        ],
    },
}

WINDOWS = [
    ('node115-fp-node-runtime-w14-15a2030', 'anyhow_wrap::wrap_error (0x15a2030)', 0x15a2030, 0x15a2092, 'wrap_98', {}),
    ('node115-fp-node-runtime-w14-5a54a40', 'drop_in_place::<Vec<Item304>> (0x5a54a40)', 0x5a54a40, 0x5a54b31, 'drop_vec_item304', {}),
    ('node115-fp-node-runtime-w14-4e00a30', '<Box<[Item48]> as FromIterator>::from_iter (0x4e00a30)', 0x4e00a30, 0x4e00be6, 'from_iter_item48', {}),
    ('node115-fp-node-runtime-w14-2ad4dc0', 'connections::Connections::new (0x2ad4dc0)', 0x2ad4dc0, 0x2ad501f, 'connections_new_607', {}),
    ('node115-fp-node-runtime-w14-2ad5020', 'connections::Connections::new (0x2ad5020)', 0x2ad5020, 0x2ad527f, 'connections_new_607', {}),
    ('node115-fp-node-runtime-w14-4fcb120', 'profiled_rw_lock::ProfiledRwLock::compute_write (0x4fcb120)', 0x4fcb120, 0x4fcb584, 'compute_write_1124_a', {}),
    ('node115-fp-node-runtime-w14-4fcc3a0', 'profiled_rw_lock::ProfiledRwLock::compute_write (0x4fcc3a0)', 0x4fcc3a0, 0x4fcc804, 'compute_write_1124_b', {}),
    ('node115-fp-node-runtime-w14-4fca1c0', 'profiled_rw_lock::compute_write::{{closure}} (0x4fca1c0)', 0x4fca1c0, 0x4fca671, 'compute_write_w1201', {}),
    ('node115-fp-node-runtime-w14-4fcbe60', 'profiled_rw_lock::compute_write::{{closure}} (0x4fcbe60)', 0x4fcbe60, 0x4fcc3a0, 'compute_write_w1344a', {}),
    ('node115-fp-node-runtime-w14-4fcc810', 'profiled_rw_lock::compute_write::{{closure}} (0x4fcc810)', 0x4fcc810, 0x4fccd50, 'compute_write_w1344b', {}),
    ('node115-fp-node-runtime-w14-4fca680', 'profiled_rw_lock::compute_write::{{closure}} (0x4fca680)', 0x4fca680, 0x4fcac02, 'compute_write_w1410', {}),
]


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def parse_target_elf_metadata(img: bytes) -> dict:
    secs = {s["name"]: s for s in sections(img)}
    text = secs[".text"]
    rela_dyn = secs[".rela.dyn"]
    rela_plt = secs[".rela.plt"]
    plt = secs[".plt"]
    dynsym = secs[".dynsym"]
    dynstr = secs[".dynstr"]

    def sym_name(idx: int) -> str:
        st_name = struct.unpack_from("<I", img, dynsym["offset"] + idx * 24)[0]
        end = img.find(b"\x00", dynstr["offset"] + st_name)
        return img[dynstr["offset"] + st_name : end].decode("utf-8", errors="replace")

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
    lock_text = (harness_dir / "Cargo.lock").read_text(encoding="utf-8")
    if "registry+" in lock_text:
        raise RuntimeError("Harness Cargo.lock must contain zero registry+ entries")
    with tempfile.TemporaryDirectory(prefix="nr-w14-ch-") as empty_ch:
        env = os.environ.copy()
        env["CARGO_HOME"] = empty_ch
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
    bin_p = target_dir / "release/node-runtime-first-party-logic-wave14"
    img = bin_p.read_bytes()
    text = [s for s in sections(img) if s["name"] == ".text"][0]
    sshift = text["offset"] - text["address"]
    nm = subprocess.check_output(["nm", "-S", "-C", "--defined-only", str(bin_p)], text=True)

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


def verify_and_build_records(root: Path, bodies: bytes) -> tuple[bytes, dict, list[dict]]:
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
        "work_item": "RE-012-i3927-node-runtime-first-party-logic-wave14",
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
    return placed_all, doc, delta_windows


def run_negative_controls(root: Path, placed: bytes, doc: dict) -> dict:
    img = (root / TARGET_REL).read_bytes()
    t = [s for s in sections(img) if s["name"] == ".text"][0]
    tshift = t["offset"] - t["address"]

    rec0 = doc["records"][0]
    src0 = bytearray(placed[rec0["placed_offset"] : rec0["placed_offset"] + rec0["size"]])
    tgt0 = img[rec0["start"] + tshift : rec0["end"] + tshift]

    src0[0] ^= 0x01
    c1 = byte_progress.compare(bytes(src0), tgt0, rec0["relocations"])
    if c1["relocation_qualified"] or not c1["non_relocation_difference_offsets"]:
        raise RuntimeError("Negative control 1 failed: flipped opcode byte not rejected")

    raw_rec = [r for r in doc["records"] if r["raw_equal"]][0]
    src_r = bytearray(placed[raw_rec["placed_offset"] : raw_rec["placed_offset"] + raw_rec["size"]])
    tgt_r = img[raw_rec["start"] + tshift : raw_rec["end"] + tshift]
    po = raw_rec["placed_relocations"][0]
    src_r[po] ^= 0xFF
    c2 = byte_progress.compare(bytes(src_r), tgt_r, raw_rec["relocations"])
    if c2["raw_equal"] or c2["relocation_qualified"]:
        raise RuntimeError("Negative control 2 failed: corrupted placed relocation not rejected")

    c3_rejected = False
    try:
        byte_progress.compare(bytes(src0[:-1]), tgt0, rec0["relocations"])
    except Exception:
        c3_rejected = True
    if not c3_rejected:
        raise RuntimeError("Negative control 3 failed: truncated body not rejected")

    return {
        "opcode_flip_rejected": True,
        "placed_reloc_corrupt_rejected": True,
        "truncated_body_rejected": True,
    }


def write_manifest(pkt_dir: Path) -> None:
    files = sorted(
        p.relative_to(pkt_dir).as_posix()
        for p in sorted(pkt_dir.rglob("*"))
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
        with tempfile.TemporaryDirectory(prefix="nr-w13-write-") as td:
            bodies = build_harness_bodies(PACKET_DIR / "harness", Path(td), run_tests=args.rust_tests)
        placed, doc, _ = verify_and_build_records(REPO_ROOT, bodies)
        neg = run_negative_controls(REPO_ROOT, placed, doc)
        rec_bytes = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
        (PACKET_DIR / "bodies.bin").write_bytes(bodies)
        (PACKET_DIR / "placed.bin").write_bytes(placed)
        (PACKET_DIR / "records.json").write_bytes(rec_bytes)
        write_manifest(PACKET_DIR)
        print("SUMMARY:", json.dumps(doc["summary"]))
        print("NEG:", json.dumps(neg))
        return

    if args.double_build:
        with tempfile.TemporaryDirectory(prefix="nr-w13-db1-") as td1, tempfile.TemporaryDirectory(prefix="nr-w13-db2-") as td2:
            b1 = build_harness_bodies(PACKET_DIR / "harness", Path(td1), run_tests=args.rust_tests)
            b2 = build_harness_bodies(PACKET_DIR / "harness", Path(td2), run_tests=False)
        if b1 != b2:
            raise RuntimeError("Non-deterministic double-build bodies.bin")
        if b1 != (PACKET_DIR / "bodies.bin").read_bytes():
            raise RuntimeError("Rebuilt bodies.bin differs from committed bodies.bin")
        placed, doc, _ = verify_and_build_records(REPO_ROOT, b1)
        if placed != (PACKET_DIR / "placed.bin").read_bytes():
            raise RuntimeError("Rebuilt placed.bin differs from committed placed.bin")
        rec_bytes = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
        if rec_bytes != (PACKET_DIR / "records.json").read_bytes():
            raise RuntimeError("Rebuilt records.json differs from committed records.json")
        run_negative_controls(REPO_ROOT, placed, doc)
        print(json.dumps({"double_build": "ok", "summary": doc["summary"]}, indent=2))
        return

    bodies = (PACKET_DIR / "bodies.bin").read_bytes()
    placed, doc, _ = verify_and_build_records(REPO_ROOT, bodies)
    if placed != (PACKET_DIR / "placed.bin").read_bytes():
        raise RuntimeError("placed.bin mismatch")
    rec_bytes = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
    if rec_bytes != (PACKET_DIR / "records.json").read_bytes():
        raise RuntimeError("records.json mismatch")
    neg = run_negative_controls(REPO_ROOT, placed, doc)
    print(json.dumps({
        "target_sha256": TARGET_SHA256,
        "summary": doc["summary"],
        "negative_controls": neg,
    }, indent=2))


if __name__ == "__main__":
    main()
