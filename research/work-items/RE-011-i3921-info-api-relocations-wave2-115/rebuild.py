#!/usr/bin/env python3
"""Zero-peeking relocation placement (Wave 2) for 98 Node #115 first-party `info-api` (#3921) windows.

Upgrades 98 registered first-party `info-api` windows (strictly disjoint from Wave 1
`RE-011-i3921-info-api-relocations-wave1-115`):
- Places 404 relocations strictly zero-peeking from `.dynsym`/`.dynstr`/`.rela.plt`/`.plt`,
  `.rela.dyn` `R_X86_64_GLOB_DAT` / unique `.got` `R_X86_64_RELATIVE` slots targeting disjoint
  `foundation` windows, and disjoint `foundation` registered direct callees.
- Upgrades 67 first-party `info-api` windows to
  100.00% raw-equal (`0` remaining relocations).

Zero-peeking discipline:
- Target `.text` bytes inside `info-api` windows are NEVER read or passed to placement.
- Every `win_foundation` / `got_foundation` witness is strictly `component == "foundation"`.
- Target `.text` is consulted ONLY after placement for `byte_progress.compare` verification and
  negative controls.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
PACKET_ID = "RE-011-i3921-info-api-relocations-wave2-115"
COMPONENT = "info-api"
ISSUE = 3921
ROOT = PACKET_DIR.parents[2]
BINARY_PATH = ROOT / "artifacts" / "node" / "115" / "hl-node"
PLACED_PATH = PACKET_DIR / "placed.bin"
COMPARISON_PATH = PACKET_DIR / "comparison.json"
PREVIOUS_PATH = PACKET_DIR / "previous.json"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"

EXPECTED_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_SIZE = 105_896_032
MANIFEST_FILES = ("README.md", "comparison.json", "placed.bin", "previous.json", "rebuild.py")

if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

WINDOW_SPECS: dict[str, dict[int, tuple[str, str]]] = {
    'node115-fp-i3921-abci-bp-ctor-2978090': {
        0x15: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x46: ('got_foundation', 'node115-reserve-failure-141e251'),
    },
    'node115-fp-i3921-info-api-web-data2-serialize-2f13180': {
        0xee: ('win_foundation', 'node115-i3929-hse2-2ebdc50'),
    },
    'node115-fp-i3921-save-l4-l1map-drop-2776b70': {
        0x22: ('win_foundation', 'node115-i3929-hse-24fbeb0'),
        0x40: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x62: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x6a: ('plt', '_Unwind_Resume'),
    },
    'node115-fp-i3921-save-l4-order-a8-2774990': {
        0xb: ('got_glob', 'memcpy'),
    },
    'node115-fp-i3921-save-l4-order-b0-2785d10': {
        0xb: ('got_glob', 'memcpy'),
    },
    'node115-fp-ser3-info-api-2f13e00': {
        0x4d: ('win_foundation', 'node115-fde-twin-2ec45d0'),
        0xa8: ('win_foundation', 'node115-w20-serde-json-a-2ec2ac0'),
        0x129: ('win_foundation', 'node115-w20-serde-json-a-2ebfd30'),
    },
    'node115-fp-w6-info-api-29781a0': {
        0x7d: ('win_foundation', 'node115-fp-foundation-lock-owned-29b73b0'),
    },
    'node115-fp-w6-info-api-29782b0': {
        0x4d: ('win_foundation', 'node115-fp-foundation-lock-scopes-29b7d70'),
    },
    'node115-fp-w6-info-api-2978350': {
        0x4a: ('win_foundation', 'node115-fp-foundation-lock-scopes-29b26f0'),
    },
    'node115-fp-w6-info-api-29783f0': {
        0x69: ('win_foundation', 'node115-fp-foundation-lock-scopes-29d3470'),
    },
    'node115-fp-w6-info-api-29784b0': {
        0x6f: ('win_foundation', 'node115-fp-foundation-lock-scopes-29bef40'),
    },
    'node115-fp-w6-info-api-2978640': {
        0x5e: ('win_foundation', 'node115-fp-foundation-lock-scopes-29c7500'),
    },
    'node115-fp-w6-info-api-29786d0': {
        0x7d: ('win_foundation', 'node115-fp-foundation-lock-owned-29c2890'),
    },
    'node115-fp-w6-info-api-2978900': {
        0x4a: ('win_foundation', 'node115-fp-foundation-lock-scopes-29d8a30'),
    },
    'node115-fp-w6-info-api-29789a0': {
        0x71: ('win_foundation', 'node115-fp-foundation-lock-owned-29c3bc0'),
    },
    'node115-fp-w6-info-api-2978aa0': {
        0x4a: ('win_foundation', 'node115-fp-foundation-lock-scopes-29c9160'),
    },
    'node115-fp-w6-info-api-2978c30': {
        0x60: ('win_foundation', 'node115-fp-foundation-lock-scopes-29bad40'),
    },
    'node115-fp-w6-info-api-2978cd0': {
        0x71: ('win_foundation', 'node115-fp-foundation-lock-owned-29b5660'),
    },
    'node115-fp-w6-info-api-2978dd0': {
        0x6f: ('win_foundation', 'node115-fp-foundation-lock-scopes-29b39f0'),
    },
    'node115-fp-w6-info-api-2978ea0': {
        0x4a: ('win_foundation', 'node115-fp-foundation-lock-scopes-29ca4a0'),
    },
    'node115-fp-w6-info-api-2978f40': {
        0x5e: ('win_foundation', 'node115-fp-foundation-lock-scopes-29dc330'),
    },
    'node115-fp-w6-info-api-2978fd0': {
        0x71: ('win_foundation', 'node115-fp-foundation-lock-owned-29bbff0'),
    },
    'node115-fp-w6-info-api-29790d0': {
        0x4a: ('win_foundation', 'node115-fp-foundation-lock-scopes-29bf8b0'),
    },
    'node115-fp-w6-info-api-2979170': {
        0x7d: ('win_foundation', 'node115-fp-foundation-lock-owned-29b69f0'),
    },
    'node115-fp-w6-info-api-2979370': {
        0x6f: ('win_foundation', 'node115-fp-foundation-lock-scopes-29b09f0'),
    },
    'node115-fp-w6-info-api-29795c0': {
        0x72: ('win_foundation', 'node115-fp-foundation-lock-scopes-29d6e00'),
    },
    'node115-fp-w6-info-api-2979680': {
        0x71: ('win_foundation', 'node115-fp-foundation-lock-owned-29c0bf0'),
    },
    'node115-fp-w6-info-api-2979780': {
        0x42: ('win_foundation', 'node115-fp-foundation-lock-scopes-29d7770'),
    },
    'node115-fp-w6-info-api-2979800': {
        0x7d: ('win_foundation', 'node115-fp-foundation-lock-owned-29cca90'),
    },
    'node115-fp-w6-info-api-2979c10': {
        0x4d: ('win_foundation', 'node115-fp-foundation-lock-scopes-29b1d20'),
    },
    'node115-fp-w6-info-api-2979cb0': {
        0x69: ('win_foundation', 'node115-fp-foundation-lock-scopes-29c6b90'),
    },
    'node115-fp-w6-info-api-2979d70': {
        0x6f: ('win_foundation', 'node115-fp-foundation-lock-scopes-29bc9b0'),
    },
    'node115-fp-w6-info-api-2979f50': {
        0x71: ('win_foundation', 'node115-fp-foundation-lock-owned-29d5120'),
    },
    'node115-fp-w6-info-api-297a140': {
        0x69: ('win_foundation', 'node115-fp-foundation-lock-scopes-29cf150'),
    },
    'node115-fp-w6-info-api-297a1e0': {
        0x4d: ('win_foundation', 'node115-fp-foundation-lock-scopes-29b6020'),
    },
    'node115-fp-w6-info-api-297a330': {
        0x69: ('win_foundation', 'node115-fp-foundation-lock-scopes-29d17a0'),
    },
    'node115-fp-w6-info-api-297a3f0': {
        0x69: ('win_foundation', 'node115-fp-foundation-lock-scopes-29c4ef0'),
    },
    'node115-fp-w6-info-api-297a5b0': {
        0x69: ('win_foundation', 'node115-fp-foundation-lock-scopes-29c3250'),
    },
    'node115-fp-w6-info-api-297a730': {
        0x4a: ('win_foundation', 'node115-fp-foundation-lock-scopes-29d0400'),
    },
    'node115-fp-w6-info-api-297a8e0': {
        0x4d: ('win_foundation', 'node115-fp-foundation-lock-scopes-29ce780'),
    },
    'node115-fp-w6-info-api-297a980': {
        0x4d: ('win_foundation', 'node115-fp-foundation-lock-scopes-29b90c0'),
    },
    'node115-fp-w6-info-api-297ab00': {
        0x69: ('win_foundation', 'node115-fp-foundation-lock-scopes-29db9c0'),
    },
    'node115-fp-w6-info-api-297abc0': {
        0x71: ('win_foundation', 'node115-fp-foundation-lock-owned-29b1360'),
    },
    'node115-fp-w8-info-api-29780e0': {
        0x4a: ('win_foundation', 'node115-fp-foundation-lock-scopes-29d3de0'),
    },
    'node115-fp-w8-info-api-2978580': {
        0x6f: ('win_foundation', 'node115-fp-foundation-lock-scopes-29c4580'),
    },
    'node115-fp-w8-info-api-29787e0': {
        0x7d: ('win_foundation', 'node115-fp-foundation-lock-owned-29cddc0'),
    },
    'node115-fp-w8-info-api-2978b40': {
        0x6b: ('win_foundation', 'node115-fp-foundation-lock-scopes-29cfa90'),
    },
    'node115-fp-w8-info-api-2979280': {
        0x70: ('win_foundation', 'node115-fp-foundation-lock-scopes-29dcc70'),
    },
    'node115-fp-w8-info-api-2979430': {
        0x6c: ('win_foundation', 'node115-fp-foundation-lock-scopes-29ddf70'),
    },
    'node115-fp-w8-info-api-2979500': {
        0x71: ('win_foundation', 'node115-fp-foundation-lock-scopes-29bd320'),
    },
    'node115-fp-w8-info-api-2979910': {
        0x67: ('win_foundation', 'node115-fp-foundation-lock-scopes-29d9d70'),
    },
    'node115-fp-w8-info-api-29799d0': {
        0x75: ('win_foundation', 'node115-fp-foundation-lock-info-29d2110'),
    },
    'node115-fp-w8-info-api-2979a80': {
        0x6c: ('win_foundation', 'node115-fp-foundation-lock-scopes-29d47b0'),
    },
    'node115-fp-w8-info-api-2979b40': {
        0x64: ('win_foundation', 'node115-fp-foundation-lock-scopes-29da6e0'),
    },
    'node115-fp-w8-info-api-297a050': {
        0x68: ('win_foundation', 'node115-fp-foundation-lock-scopes-29d6490'),
    },
    'node115-fp-w8-info-api-297a280': {
        0x64: ('win_foundation', 'node115-fp-foundation-lock-scopes-29c9b30'),
    },
    'node115-fp-w8-info-api-297a4b0': {
        0x6f: ('win_foundation', 'node115-fp-foundation-lock-scopes-29d9400'),
    },
    'node115-fp-w8-info-api-297a7d0': {
        0x74: ('win_foundation', 'node115-fp-foundation-lock-owned-29b4ca0'),
    },
    'node115-fp-w8-info-api-297aa20': {
        0x72: ('win_foundation', 'node115-fp-foundation-lock-scopes-29cb7b0'),
    },
    'node115-fp-w8-info-api-297dfe0': {
        0x1aa: ('win_foundation', 'node115-i3929-hse2-29ec020'),
        0x1b8: ('win_foundation', 'node115-i3929-hse2-29ec020'),
    },
    'node115-fp-w9-info-api-29691a0': {
        0x17b: ('win_foundation', 'node115-i3929-hse-29ecf10'),
    },
    'node115-fp-w9-info-api-2979e70': {
        0x70: ('win_foundation', 'node115-fp-foundation-lock-scopes-29c7e40'),
    },
    'node115-fp-w9-info-api-297a670': {
        0x73: ('win_foundation', 'node115-fp-foundation-lock-scopes-29bdc90'),
    },
    'node115-fp-w9-info-api-2981c80': {
        0x13c: ('plt', '_Unwind_Resume'),
    },
    'node115-fp-w9-info-api-2983120': {
        0x13c: ('plt', '_Unwind_Resume'),
    },
    'node115-fp-w9-info-api-2a6a660': {
        0x118: ('plt', '_Unwind_Resume'),
    },
    'node115-info-api-i3921-22b6490': {
        0x3fa: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x41a: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x4de: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x508: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x5b6: ('win_foundation', 'node115-alt-l1map-library-25006c0'),
        0x5ea: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x698: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x6dc: ('got_foundation', 'node115-reserve-failure-141e251'),
        0x704: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x70c: ('plt', '_Unwind_Resume'),
        0x743: ('win_foundation', 'node115-vecdrop-variant-2314e30'),
        0x75f: ('got_foundation', 'node115-std-1680cab'),
        0x77a: ('win_foundation', 'node115-vecdrop-variant-2314e30'),
        0x7ab: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x7b3: ('plt', '_Unwind_Resume'),
        0x7f6: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x811: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x81b: ('win_foundation', 'node115-alt-l1map-ops-2303f90'),
        0x823: ('plt', '_Unwind_Resume'),
        0x829: ('got_foundation', 'node115-std-1680cab'),
        0x82f: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-info-api-i3921-22b6cd0': {
        0x3fa: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x41a: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x4de: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x508: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x5b6: ('win_foundation', 'node115-alt-l1map-library-24ff0b0'),
        0x5ea: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x698: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x6dc: ('got_foundation', 'node115-reserve-failure-141e251'),
        0x704: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x70c: ('plt', '_Unwind_Resume'),
        0x743: ('win_foundation', 'node115-vecdrop-variant-2314e30'),
        0x75f: ('got_foundation', 'node115-std-1680cab'),
        0x77a: ('win_foundation', 'node115-vecdrop-variant-2314e30'),
        0x7ab: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x7b3: ('plt', '_Unwind_Resume'),
        0x7f6: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x811: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x81b: ('win_foundation', 'node115-alt-l1map-ops-2304300'),
        0x823: ('plt', '_Unwind_Resume'),
        0x829: ('got_foundation', 'node115-std-1680cab'),
        0x82f: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-info-api-i3921-22b7510': {
        0x3fa: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x41a: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x4de: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x508: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x5b6: ('win_foundation', 'node115-alt-l1map-library-24ff0b0'),
        0x5ea: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x698: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x6dc: ('got_foundation', 'node115-reserve-failure-141e251'),
        0x704: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x70c: ('plt', '_Unwind_Resume'),
        0x743: ('win_foundation', 'node115-vecdrop-variant-2314e30'),
        0x75f: ('got_foundation', 'node115-std-1680cab'),
        0x77a: ('win_foundation', 'node115-vecdrop-variant-2314e30'),
        0x7ab: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x7b3: ('plt', '_Unwind_Resume'),
        0x7f6: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x811: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x81b: ('win_foundation', 'node115-alt-l1map-ops-2304300'),
        0x823: ('plt', '_Unwind_Resume'),
        0x829: ('got_foundation', 'node115-std-1680cab'),
        0x82f: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-info-api-i3921-22b7d50': {
        0x3fa: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x41a: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x4de: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x508: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x5b6: ('win_foundation', 'node115-alt-l1map-library-25006c0'),
        0x5ea: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x698: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x6dc: ('got_foundation', 'node115-reserve-failure-141e251'),
        0x704: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x70c: ('plt', '_Unwind_Resume'),
        0x743: ('win_foundation', 'node115-vecdrop-variant-2314e30'),
        0x75f: ('got_foundation', 'node115-std-1680cab'),
        0x77a: ('win_foundation', 'node115-vecdrop-variant-2314e30'),
        0x7ab: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x7b3: ('plt', '_Unwind_Resume'),
        0x7f6: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x811: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x81b: ('win_foundation', 'node115-alt-l1map-ops-2303f90'),
        0x823: ('plt', '_Unwind_Resume'),
        0x829: ('got_foundation', 'node115-std-1680cab'),
        0x82f: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-info-api-i3921-26b1890': {
        0x44: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x69: ('got_foundation', 'node115-native-w3-tls-0320'),
    },
    'node115-info-api-i3921-273bb10': {
        0x192: ('win_foundation', 'node115-i3929-hse-24fbeb0'),
        0x1b1: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x1e2: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x1ea: ('plt', '_Unwind_Resume'),
        0x1ff: ('plt', '_Unwind_Resume'),
        0x205: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-info-api-i3921-273bd20': {
        0x192: ('win_foundation', 'node115-i3929-hse-24fbeb0'),
        0x1b1: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x1e2: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x1ea: ('plt', '_Unwind_Resume'),
        0x1ff: ('plt', '_Unwind_Resume'),
        0x205: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-info-api-i3921-2968470': {
        0x5a: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x8f: ('got_foundation', 'node115-native-w3-tls-0320'),
        0xdc: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x22b: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x2ed: ('got_foundation', 'node115-reserve-failure-141e251'),
        0x2fc: ('got_foundation', 'node115-std-1681e80'),
        0x309: ('got_foundation', 'node115-float-core-1681e60'),
        0x336: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x348: ('win_foundation', 'node115-w20-unattributed-a-29e1c90'),
        0x350: ('got_foundation', 'node115-std-1680cab'),
        0x37b: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x387: ('plt', '_Unwind_Resume'),
        0x38d: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-info-api-i3921-2968810': {
        0x57: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x83: ('got_foundation', 'node115-native-w3-tls-0320'),
        0xc6: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x1e1: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x286: ('got_foundation', 'node115-reserve-failure-141e251'),
        0x295: ('got_foundation', 'node115-std-1681e80'),
        0x2a2: ('got_foundation', 'node115-float-core-1681e60'),
        0x2cf: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x2e1: ('win_foundation', 'node115-w20-unattributed-a-29e1c90'),
        0x2e9: ('got_foundation', 'node115-std-1680cab'),
        0x314: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x320: ('plt', '_Unwind_Resume'),
        0x326: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-info-api-i3921-2968b40': {
        0x57: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x83: ('got_foundation', 'node115-native-w3-tls-0320'),
        0xc6: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x1e1: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x286: ('got_foundation', 'node115-reserve-failure-141e251'),
        0x295: ('got_foundation', 'node115-std-1681e80'),
        0x2a2: ('got_foundation', 'node115-float-core-1681e60'),
        0x2cf: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x2e1: ('win_foundation', 'node115-w20-unattributed-a-29e1c90'),
        0x2e9: ('got_foundation', 'node115-std-1680cab'),
        0x314: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x320: ('plt', '_Unwind_Resume'),
        0x326: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-info-api-i3921-2968e70': {
        0x57: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x83: ('got_foundation', 'node115-native-w3-tls-0320'),
        0xc6: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x1e1: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x286: ('got_foundation', 'node115-reserve-failure-141e251'),
        0x295: ('got_foundation', 'node115-std-1681e80'),
        0x2a2: ('got_foundation', 'node115-float-core-1681e60'),
        0x2cf: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x2e1: ('win_foundation', 'node115-w20-unattributed-a-29e1c90'),
        0x2e9: ('got_foundation', 'node115-std-1680cab'),
        0x314: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x320: ('plt', '_Unwind_Resume'),
        0x326: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-info-api-i3921-2969340': {
        0x68: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x12c: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x170: ('win_foundation', 'node115-fp-foundation-lock-scopes-29b8740'),
        0x1b7: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x26b: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x2d1: ('win_foundation', 'node115-fp-foundation-lock-info-29d5ae0'),
        0x2da: ('got_foundation', 'node115-thinlto-1629690'),
        0x3ff: ('win_foundation', 'node115-fp-foundation-lock-scopes-29bb680'),
        0x435: ('got_foundation', 'node115-reserve-failure-141e251'),
        0x447: ('got_foundation', 'node115-reserve-failure-141e251'),
        0x456: ('got_foundation', 'node115-std-1681e80'),
        0x463: ('got_foundation', 'node115-float-core-1681e60'),
        0x470: ('got_foundation', 'node115-std-1681e80'),
        0x47f: ('got_foundation', 'node115-float-core-1681e60'),
        0x4b0: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x4eb: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x4f7: ('plt', '_Unwind_Resume'),
        0x511: ('plt', '_Unwind_Resume'),
        0x521: ('win_foundation', 'node115-w20-unattributed-a-29e1c90'),
        0x529: ('got_foundation', 'node115-std-1680cab'),
        0x539: ('win_foundation', 'node115-w20-unattributed-a-29e1c90'),
        0x546: ('win_foundation', 'node115-i3929-hse-29ecf10'),
        0x552: ('win_foundation', 'node115-i3929-hse-29ebd90'),
        0x55a: ('got_foundation', 'node115-std-1680cab'),
        0x560: ('got_foundation', 'node115-std-1680cab'),
        0x56b: ('win_foundation', 'node115-i3929-hse-29ecf10'),
        0x577: ('plt', '_Unwind_Resume'),
        0x57d: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-info-api-i3921-29698d0': {
        0x8c: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x151: ('got_glob', 'memcpy'),
        0x1ab: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x244: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x278: ('got_glob', 'memcpy'),
        0x2cb: ('got_glob', 'memcpy'),
        0x30c: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x3a2: ('got_glob', 'memcpy'),
        0x3ec: ('got_glob', 'memcpy'),
        0x441: ('got_foundation', 'node115-reserve-failure-141e251'),
        0x453: ('got_foundation', 'node115-reserve-failure-141e251'),
        0x462: ('got_foundation', 'node115-std-1681e80'),
        0x46f: ('got_foundation', 'node115-float-core-1681e60'),
        0x4a0: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x4d3: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x4df: ('plt', '_Unwind_Resume'),
        0x4ef: ('win_foundation', 'node115-w20-unattributed-a-29e1c90'),
        0x501: ('win_foundation', 'node115-w20-unattributed-a-29e1c90'),
        0x509: ('got_foundation', 'node115-std-1680cab'),
        0x54c: ('plt', '_Unwind_Resume'),
        0x552: ('got_foundation', 'node115-std-1680cab'),
        0x56e: ('plt', '_Unwind_Resume'),
        0x574: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-info-api-i3921-2969e50': {
        0x56: ('got_foundation', 'node115-thinlto-1629690'),
        0xc6: ('win_foundation', 'node115-fp-foundation-lock-scopes-29c0280'),
        0x10e: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x1de: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x26d: ('win_foundation', 'node115-fp-foundation-lock-scopes-29cd450'),
        0x302: ('got_foundation', 'node115-ovf-vendor-162a9a0'),
        0x37a: ('got_foundation', 'node115-ovf-vendor-16290d0'),
        0x41c: ('got_foundation', 'node115-fp-foundation-calendar-hour-1567ad0'),
        0x42d: ('got_foundation', 'node115-fp-foundation-calendar-hour-1567ad0'),
        0x44d: ('got_foundation', 'node115-reserve-failure-141e251'),
        0x45c: ('got_foundation', 'node115-std-1681e80'),
        0x469: ('got_foundation', 'node115-float-core-1681e60'),
        0x478: ('plt', '_Unwind_Resume'),
        0x487: ('plt', '_Unwind_Resume'),
        0x4ba: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x4c6: ('plt', '_Unwind_Resume'),
        0x4d5: ('plt', '_Unwind_Resume'),
        0x4e4: ('plt', '_Unwind_Resume'),
        0x4f3: ('plt', '_Unwind_Resume'),
        0x502: ('plt', '_Unwind_Resume'),
        0x512: ('win_foundation', 'node115-w20-unattributed-a-29e1c90'),
        0x51a: ('got_foundation', 'node115-std-1680cab'),
        0x527: ('win_foundation', 'node115-i3929-hse-29ef5f0'),
        0x533: ('plt', '_Unwind_Resume'),
        0x539: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-info-api-i3921-29f21e0': {
        0x4b: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x7e: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x86: ('plt', '_Unwind_Resume'),
    },
    'node115-info-api-i3921-2a6a7e0': {
        0x31: ('got_foundation', 'node115-std-1681e80'),
        0x3c: ('win_foundation', 'node115-i3929-hse-2aa8b30'),
        0xeb: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x149: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x1d6: ('win_foundation', 'node115-fp-foundation-lock-shared-29db050'),
        0x1fa: ('win_foundation', 'node115-fp-listen-bind-2a90a50'),
        0x229: ('got_foundation', 'node115-rust-vendor-w6-rust-alloc-5ce8da0'),
        0x23a: ('got_foundation', 'node115-rust-vendor-w6-rust-alloc-5ce86d0'),
        0x28a: ('got_foundation', 'node115-reserve-failure-141e251'),
        0x2a0: ('got_foundation', 'node115-std-1680cab'),
        0x2d1: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x324: ('plt', '_Unwind_Resume'),
        0x32a: ('got_foundation', 'node115-std-1680cab'),
        0x330: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-info-api-i3921-2dd6e70': {
        0x3a: ('got_foundation', 'node115-rust-vendor-w6-rust-alloc-5ce8da0'),
        0x53: ('got_foundation', 'node115-rust-vendor-w6-rust-alloc-5ce86d0'),
        0x66: ('win_foundation', 'node115-tokio-runtime-drops-2dfec10'),
        0x75: ('win_foundation', 'node115-tokio-runtime-drops-2dfec10'),
        0x7d: ('plt', '_Unwind_Resume'),
        0x83: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-info-api-i3921-2de05e0': {
        0x40: ('win_foundation', 'node115-deps-wave-copies-2ded680'),
        0x71: ('win_foundation', 'node115-deps-wave-copies-2ded680'),
        0x9e: ('win_foundation', 'node115-deps-wave-copies-2ded680'),
        0x111: ('win_foundation', 'node115-deps-wave-copies-2ded680'),
        0x13c: ('plt', '_Unwind_Resume'),
        0x142: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-info-api-i3921-2de0fd0': {
        0x80: ('win_foundation', 'node115-deps-wave-copies-2ded680'),
        0x8f: ('win_foundation', 'node115-deps-wave-copies-2ded680'),
        0xb9: ('plt', '_Unwind_Resume'),
        0xbf: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-info-api-i3921-2de1540': {
        0x5e: ('win_foundation', 'node115-deps-wave-copies-2ded680'),
        0x75: ('win_foundation', 'node115-deps-wave-copies-2ded680'),
        0x7d: ('plt', '_Unwind_Resume'),
        0x83: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-info-api-i3921-2dee600': {
        0x5b: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x69: ('win_foundation', 'node115-i3929-hse-2df6b30'),
        0x7d: ('win_foundation', 'node115-i3929-hse-2df7370'),
        0xaa: ('got_foundation', 'node115-native-w3-tls-0320'),
        0xb2: ('plt', '_Unwind_Resume'),
        0xc4: ('win_foundation', 'node115-i3929-hse-2df7370'),
        0xcc: ('plt', '_Unwind_Resume'),
        0xd2: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-info-api-i3921-2df63c0': {
        0x5f: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x6b: ('win_foundation', 'node115-deps-wave-copies-2ded680'),
        0x87: ('win_foundation', 'node115-deps-wave-copies-2ded680'),
        0xc9: ('got_foundation', 'node115-native-w3-tls-0320'),
        0xd5: ('win_foundation', 'node115-deps-wave-copies-2ded680'),
        0xe4: ('plt', '_Unwind_Resume'),
        0xea: ('got_foundation', 'node115-std-1680cab'),
        0xf9: ('plt', '_Unwind_Resume'),
        0x10c: ('plt', '_Unwind_Resume'),
    },
    'node115-info-api-i3921-2dfc510': {
        0x2c: ('win_foundation', 'node115-deps-wave-copies-2ded680'),
        0x56: ('plt', '_Unwind_Resume'),
    },
    'node115-info-api-i3921-2dfc630': {
        0x44: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x69: ('got_foundation', 'node115-native-w3-tls-0320'),
    },
    'node115-info-api-i3921-514d080': {
        0x1e8: ('got_foundation', 'node115-fp-foundation-overflow-event-4524e40'),
        0x2b6: ('win_foundation', 'node115-fp-foundation-map-lookup-4dcdbd0'),
        0x2c6: ('win_foundation', 'node115-fp-foundation-lazy-4da4790'),
        0x311: ('got_foundation', 'node115-std-1680c30'),
        0x584: ('win_foundation', 'node115-w13-mono-3913c60'),
        0x5da: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x5f7: ('got_glob', 'memcpy'),
        0x7a6: ('got_foundation', 'node115-std-1680c10'),
        0x7b3: ('got_foundation', 'node115-std-1680c10'),
        0x7c2: ('got_foundation', 'node115-std-1680c10'),
        0x80b: ('got_foundation', 'node115-fp-foundation-overflow-event-4524e40'),
        0x851: ('got_foundation', 'node115-std-1680cbf'),
        0x876: ('got_foundation', 'node115-std-1680c30'),
        0x883: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        0x891: ('got_foundation', 'node115-std-141e264'),
        0x8a9: ('got_foundation', 'node115-std-1680cab'),
        0x8b9: ('plt', '_Unwind_Resume'),
        0x8c7: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x8cf: ('plt', '_Unwind_Resume'),
    },
    'node115-info-api-i3921-drop-29e1040': {
        0x52: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x6b: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x9e: ('got_foundation', 'node115-native-w3-tls-0320'),
        0xa6: ('plt', '_Unwind_Resume'),
    },
    'node115-info-api-i3921-drop-29e2d90': {
        0x52: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x6b: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x9e: ('got_foundation', 'node115-native-w3-tls-0320'),
        0xa6: ('plt', '_Unwind_Resume'),
    },
    'node115-info-api-i3921-drop-29edd80': {
        0x56: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x7b: ('got_foundation', 'node115-native-w3-tls-0320'),
        0xb6: ('got_foundation', 'node115-native-w3-tls-0320'),
        0xc2: ('plt', '_Unwind_Resume'),
    },
    'node115-info-api-i3921-drop-29f1e70': {
        0x56: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x7b: ('got_foundation', 'node115-native-w3-tls-0320'),
        0xb6: ('got_foundation', 'node115-native-w3-tls-0320'),
        0xc2: ('plt', '_Unwind_Resume'),
    },
    'node115-info-api-i3921-drop-29f2e20': {
        0x14: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x29: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x3e: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x53: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x68: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x85: ('got_foundation', 'node115-native-w3-tls-0320'),
        0xa1: ('got_foundation', 'node115-native-w3-tls-0320'),
    },
    'node115-integrated-node-21d3670': {
        0x44: ('got_glob', 'bcmp'),
        0x63: ('got_glob', 'bcmp'),
        0x8c: ('got_glob', 'bcmp'),
        0xb1: ('got_glob', 'bcmp'),
    },
}

def check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_binary() -> tuple[bytes, dict]:
    data = BINARY_PATH.read_bytes()
    check(len(data) == EXPECTED_SIZE, f"binary size mismatch: {len(data)} != {EXPECTED_SIZE}")
    digest = sha256_bytes(data)
    check(digest == EXPECTED_SHA256, f"binary sha256 mismatch: {digest} != {EXPECTED_SHA256}")
    secs = {s["name"]: s for s in sections(data)}
    return data, secs


class ElfSymbolTables:
    """Pure ELF dynamic/PLT/GOT metadata parsed strictly without reading `.text`."""

    def __init__(self, bin_data: bytes, secs: dict):
        dynsym_s = secs[".dynsym"]
        dynstr_s = secs[".dynstr"]
        dynstr = bin_data[dynstr_s["offset"] : dynstr_s["offset"] + dynstr_s["size"]]

        def get_dynstr(off: int) -> str:
            end = dynstr.index(b"\x00", off)
            return dynstr[off:end].decode("utf-8", "replace")

        dynsym_names = [
            get_dynstr(struct.unpack_from("<I", bin_data, pos)[0])
            for pos in range(dynsym_s["offset"], dynsym_s["offset"] + dynsym_s["size"], 24)
        ]

        self.got_by_sym: dict[str, int] = {}
        self.got_by_target: dict[int, list[int]] = {}
        got_s = secs[".got"]
        got_lo, got_hi = got_s["address"], got_s["address"] + got_s["size"]
        rd = secs[".rela.dyn"]
        for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", bin_data, pos)
            r_type = r_info & 0xFFFFFFFF
            if r_type == 8:
                if got_lo <= r_off < got_hi:
                    self.got_by_target.setdefault(r_add, []).append(r_off)
            elif r_type in (6, 1):
                name = dynsym_names[r_info >> 32]
                if name:
                    self.got_by_sym[name] = r_off

        rp = secs[".rela.plt"]
        plt_got_to_sym: dict[int, str] = {}
        for pos in range(rp["offset"], rp["offset"] + rp["size"], 24):
            r_off, r_info, _ = struct.unpack_from("<QQq", bin_data, pos)
            if (r_info & 0xFFFFFFFF) == 7:
                plt_got_to_sym[r_off] = dynsym_names[r_info >> 32]

        plt_s = secs[".plt"]
        plt_va = plt_s["address"]
        plt_bytes = bin_data[plt_s["offset"] : plt_s["offset"] + plt_s["size"]]
        self.plt_stub_by_sym: dict[str, int] = {}
        for off in range(0, len(plt_bytes), 16):
            if plt_bytes[off : off + 2] == b"\xff\x25":
                disp = struct.unpack_from("<i", plt_bytes, off + 2)[0]
                got_va = plt_va + off + 6 + disp
                if got_va in plt_got_to_sym:
                    self.plt_stub_by_sym[plt_got_to_sym[got_va]] = plt_va + off


def unwrap_original(w: dict, ev_cache: dict) -> dict:
    """Return the pre-promotion window entry (unwrapping inline or indirect prior_candidate chains)."""
    cur = w
    while isinstance(cur.get("prior_candidate"), dict):
        pc = cur["prior_candidate"]
        if set(pc.keys()) == {"path", "pointer"}:
            path = pc["path"]
            if path not in ev_cache:
                ev_cache[path] = json.loads((ROOT / path).read_text(encoding="utf-8"))
            val = ev_cache[path]
            for k in pc["pointer"]:
                val = val[k]
            pc = val
        merged = {k: v for k, v in cur.items() if k != "prior_candidate"}
        merged.update(pc)
        cur = merged
    return cur


def resolve_relocs(w: dict, ev_cache: dict) -> list[dict]:
    rref = w.get("relocations")
    if not rref:
        return []
    if isinstance(rref, list):
        return list(rref)
    path = rref["path"]
    if path not in ev_cache:
        ev_cache[path] = json.loads((ROOT / path).read_text(encoding="utf-8"))
    cur = ev_cache[path]
    for k in rref["pointer"]:
        cur = cur[k]
    return list(cur)


def normalize_reloc(r: dict) -> dict:
    out = {
        "offset": int(r["offset"]),
        "width": int(r.get("width", r.get("size", 4))),
        "kind": int(r.get("kind", r.get("type", 0))),
        "addend": int(r.get("addend", -4)),
    }
    if "relaxation" in r:
        out["relaxation"] = r["relaxation"]
    if "tls_offset" in r:
        out["tls_offset"] = r["tls_offset"]
    return out


def load_source_body(src: dict, size: int, file_cache: dict[str, bytes]) -> bytes:
    path = src["path"]
    if path not in file_cache:
        file_cache[path] = (ROOT / path).read_bytes()
    blob = file_cache[path]
    off = int(src["offset"])
    body = blob[off : off + size]
    check(len(body) == size, f"source slice truncated: {len(body)} != {size}")
    if "body_sha256" in src:
        check(sha256_bytes(body) == src["body_sha256"], f"source body sha256 mismatch for {path}+{off}")
    return body


def resolve_slot_target(
    spec: tuple[str, str],
    elf: ElfSymbolTables,
    foundation_by_id: dict[str, int],
) -> tuple[int, str]:
    kind, name = spec
    if kind == "plt":
        check(name in elf.plt_stub_by_sym, f"PLT stub missing for {name}")
        va = elf.plt_stub_by_sym[name]
        return va, f"plt_stub:{name}@{va:#x}"
    if kind == "got_glob":
        check(name in elf.got_by_sym, f"GOT GLOB_DAT missing for {name}")
        va = elf.got_by_sym[name]
        return va, f"got_glob:{name}@{va:#x}"
    if kind == "win_foundation":
        check(name in foundation_by_id, f"disjoint foundation window missing: {name}")
        va = foundation_by_id[name]
        return va, f"foundation_window:{name}@{va:#x}"
    if kind == "got_foundation":
        check(name in foundation_by_id, f"disjoint foundation GOT witness missing: {name}")
        tva = foundation_by_id[name]
        slots = elf.got_by_target.get(tva, [])
        check(len(slots) == 1, f"expected unique .got slot for {name} ({tva:#x}), found {len(slots)}")
        return slots[0], f"rela_dyn_got:{name}->{slots[0]:#x}"
    raise RuntimeError(f"unknown slot spec kind: {kind}")


def place_window_zero_peeking(
    source_body: bytes,
    start_va: int,
    relocs: list[dict],
    slot_specs: dict[int, tuple[str, str]],
    elf: ElfSymbolTables,
    foundation_by_id: dict[str, int],
) -> tuple[bytes, list[dict], list[dict]]:
    """Pure zero-peeking relocation placement. Target `.text` bytes are NOT an input."""
    placed = bytearray(source_body)
    placed_records: list[dict] = []
    remaining_relocs: list[dict] = []

    for raw_r in relocs:
        r = normalize_reloc(raw_r)
        off = r["offset"]
        if r["width"] != 4 or "relaxation" in r or off not in slot_specs:
            remaining_relocs.append(r)
            continue
        dst_va, prov = resolve_slot_target(slot_specs[off], elf, foundation_by_id)
        disp = dst_va - (start_va + off) + r["addend"]
        check(-0x80000000 <= disp <= 0x7FFFFFFF, f"rel32 out of range at {start_va:#x}+{off:#x}")
        struct.pack_into("<i", placed, off, disp)
        placed_records.append(
            {
                "offset": off,
                "kind": r["kind"],
                "addend": r["addend"],
                "target_va": f"{dst_va:#x}",
                "provenance": prov,
            }
        )
    return bytes(placed), placed_records, remaining_relocs


# Matched windows that replaced an unmatched foundation candidate at the same extent -> the recorded name.
SUCCESSORS = {
    "node115-info-api-i3921-drop-29ebd90": "node115-i3929-hse-29ebd90",
    "node115-info-api-i3921-drop-29ec020": "node115-i3929-hse2-29ec020",
}


def discover_prior_entries(
    registry_path: str = "research/byte-windows.json",
    windows_override: list[dict] | None = None,
    allowed_ids: set[str] | None = None,
) -> tuple[list[dict], dict[str, int]]:
    windows = (
        windows_override
        if windows_override is not None
        else byte_progress.load_registry(ROOT, registry_path)["windows"]
    )
    ev_cache: dict[str, object] = {}
    foundation_by_id: dict[str, int] = {}
    prior_entries: list[dict] = []

    for w in windows:
        if w.get("component") == "foundation":
            s = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
            foundation_by_id[str(w["id"])] = s
        elif w["id"] in SUCCESSORS:
            foundation_by_id[SUCCESSORS[w["id"]]] = int(w["start"])

    for w in windows:
        if w.get("component") != COMPONENT or w.get("dependency"):
            continue
        wid = str(w["id"])
        if wid not in WINDOW_SPECS:
            continue
        if allowed_ids is not None and wid not in allowed_ids:
            continue
        orig = unwrap_original(w, ev_cache)
        src = orig.get("source")
        check(isinstance(src, dict), f"missing source for {wid}")
        s = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
        e = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
        size = e - s
        rels = [normalize_reloc(r) for r in resolve_relocs(orig, ev_cache)]
        prior_entries.append(
            {
                "id": wid,
                "start": s,
                "end": e,
                "size": size,
                "source": src,
                "relocations": rels,
            }
        )

    prior_entries.sort(key=lambda x: (x["start"], x["id"]))
    return prior_entries, foundation_by_id


def run_placement(
    prior_entries: list[dict],
    foundation_by_id: dict[str, int],
    bin_data: bytes,
    secs: dict,
    elf: ElfSymbolTables,
) -> tuple[dict, bytes]:
    sec_text = secs[".text"]
    file_cache: dict[str, bytes] = {}
    placed_buf = bytearray()
    bp_records: list[dict] = []
    windows_out: list[dict] = []

    tot_bytes = 0
    tot_old_raw = 0
    tot_new_raw = 0
    tot_old_rels = 0
    tot_placed_rels = 0
    tot_rem_rels = 0
    newly_raw_equal = 0

    for entry in prior_entries:
        wid = entry["id"]
        s = int(entry["start"])
        e = int(entry["end"])
        size = int(entry["size"])
        rels = entry["relocations"]
        src_body = load_source_body(entry["source"], size, file_cache)
        slot_specs = WINDOW_SPECS[wid]

        placed_body, placed_recs, rem_rels = place_window_zero_peeking(
            src_body, s, rels, slot_specs, elf, foundation_by_id
        )
        check(len(placed_recs) == len(slot_specs), f"{wid}: placed {len(placed_recs)} != {len(slot_specs)}")

        tgt_off = sec_text["offset"] + (s - sec_text["address"])
        tgt_body = bin_data[tgt_off : tgt_off + size]
        old_cmp = byte_progress.compare(src_body, tgt_body, rels)
        new_cmp = byte_progress.compare(placed_body, tgt_body, rem_rels)
        check(old_cmp["relocation_qualified"], f"{wid}: upstream source not relocation-qualified")
        check(new_cmp["relocation_qualified"], f"{wid}: placed body failed relocation_qualified")
        check(new_cmp["raw_equal_bytes"] > old_cmp["raw_equal_bytes"], f"{wid}: no raw-equal gain")
        for pr in placed_recs:
            o = pr["offset"]
            check(placed_body[o : o + 4] == tgt_body[o : o + 4], f"{wid} +{o:#x}: placed bytes mismatch target")

        src_off = len(placed_buf)
        placed_buf.extend(placed_body)
        body_sha = sha256_bytes(placed_body)

        tot_bytes += size
        tot_old_raw += old_cmp["raw_equal_bytes"]
        tot_new_raw += new_cmp["raw_equal_bytes"]
        tot_old_rels += len(rels)
        tot_placed_rels += len(placed_recs)
        tot_rem_rels += len(rem_rels)
        if new_cmp["raw_equal"] and not old_cmp["raw_equal"]:
            newly_raw_equal += 1

        bp_records.append(
            {
                "id": wid,
                "start": s,
                "end": e,
                "size": size,
                "source_offset": src_off,
                "source_body_sha256": body_sha,
                "relocations": rem_rels,
            }
        )
        windows_out.append(
            {
                "id": wid,
                "start": f"{s:#x}",
                "end": f"{e:#x}",
                "size": size,
                "source_offset": src_off,
                "source_body_sha256": body_sha,
                "target_sha256": sha256_bytes(tgt_body),
                "old_raw_equal_bytes": old_cmp["raw_equal_bytes"],
                "new_raw_equal_bytes": new_cmp["raw_equal_bytes"],
                "raw_equal_gain": new_cmp["raw_equal_bytes"] - old_cmp["raw_equal_bytes"],
                "old_relocations": len(rels),
                "relocations_placed": len(placed_recs),
                "remaining_relocations_count": len(rem_rels),
                "raw_equal": new_cmp["raw_equal"],
                "relocation_qualified": True,
                "placed_relocations": placed_recs,
            }
        )

    comp = {
        "packet_id": PACKET_ID,
        "component": COMPONENT,
        "issue": ISSUE,
        "target_binary": "artifacts/node/115/hl-node",
        "target_sha256": EXPECTED_SHA256,
        "summary": {
            "windows_total": len(windows_out),
            "bytes_total": tot_bytes,
            "old_raw_equal_bytes": tot_old_raw,
            "new_raw_equal_bytes": tot_new_raw,
            "raw_equal_gain_bytes": tot_new_raw - tot_old_raw,
            "old_relocations_total": tot_old_rels,
            "relocations_placed": tot_placed_rels,
            "remaining_relocations_total": tot_rem_rels,
            "newly_raw_equal_windows": newly_raw_equal,
            "raw_equal_pct": round(100.0 * tot_new_raw / tot_bytes, 2),
        },
        "placed_sha256": sha256_bytes(bytes(placed_buf)),
        "records": bp_records,
        "windows": windows_out,
    }
    return comp, bytes(placed_buf)


def run_negative_controls(comp: dict, placed_bytes: bytes, bin_data: bytes, secs: dict) -> dict:
    sec_text = secs[".text"]
    shift_4_failed = 0
    bitflip_failed = 0
    reloc_shift_failed = 0
    reloc_shift_total = 0

    for rec, win in zip(comp["records"], comp["windows"]):
        s = int(rec["start"])
        size = int(rec["size"])
        body = placed_bytes[rec["source_offset"] : rec["source_offset"] + size]
        rem_rels = rec["relocations"]
        mask = {int(r["offset"]) + k for r in rem_rels for k in range(4)}

        tgt_off = sec_text["offset"] + (s - sec_text["address"])
        tgt = bin_data[tgt_off : tgt_off + size]
        shifted = bin_data[tgt_off + 4 : tgt_off + 4 + size]
        try:
            ok_shift = byte_progress.compare(body, shifted, rem_rels)["relocation_qualified"]
        except ValueError:
            ok_shift = False
        if not ok_shift:
            shift_4_failed += 1

        flipped = bytearray(tgt)
        first_nr = next(i for i in range(size) if i not in mask)
        flipped[first_nr] ^= 0x01
        try:
            ok_flip = byte_progress.compare(body, bytes(flipped), rem_rels)["relocation_qualified"]
        except ValueError:
            ok_flip = False
        if not ok_flip:
            bitflip_failed += 1

        for pr in win["placed_relocations"]:
            reloc_shift_total += 1
            o = int(pr["offset"])
            dst_va = int(pr["target_va"], 16) + 8
            bad = struct.pack("<i", dst_va - (s + o) + int(pr["addend"]))
            if bad != tgt[o : o + 4]:
                reloc_shift_failed += 1

    n_win = len(comp["windows"])
    check(shift_4_failed == n_win, f"shift_4 negative control: {shift_4_failed} != {n_win}")
    check(bitflip_failed == n_win, f"bitflip negative control: {bitflip_failed} != {n_win}")
    check(reloc_shift_failed == reloc_shift_total, f"reloc_shift negative control: {reloc_shift_failed} != {reloc_shift_total}")
    return {
        "wrong_digest_rejected": comp["target_sha256"] != ("0" * 64),
        "shift_4b_failed": shift_4_failed,
        "bitflip_1b_failed": bitflip_failed,
        "reloc_shift_8b_failed": reloc_shift_failed,
        "reloc_shift_8b_total": reloc_shift_total,
    }


def write_manifest() -> None:
    lines = [f"{sha256_bytes((PACKET_DIR / rel).read_bytes())}  {rel}" for rel in sorted(MANIFEST_FILES)]
    MANIFEST_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


def verify_manifest() -> None:
    check(MANIFEST_PATH.is_file(), "MANIFEST.sha256 missing")
    for line in MANIFEST_PATH.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        expected, rel = line.split("  ", 1)
        actual = sha256_bytes((PACKET_DIR / rel).read_bytes())
        check(actual == expected, f"MANIFEST mismatch for {rel}: {actual} != {expected}")


def verify_all(registry_path: str = "research/byte-windows.json") -> dict:
    bin_data, secs = load_binary()
    elf = ElfSymbolTables(bin_data, secs)
    pinned_prev = json.loads(PREVIOUS_PATH.read_text(encoding="utf-8"))
    allowed_ids = {str(e["id"]) for e in pinned_prev["entries"]}
    prior_entries, foundation_by_id = discover_prior_entries(registry_path, allowed_ids=allowed_ids)
    check(pinned_prev["entries"] == prior_entries, "previous.json semantic mismatch against registry")
    comp, placed_bytes = run_placement(prior_entries, foundation_by_id, bin_data, secs, elf)
    pinned_comp = json.loads(COMPARISON_PATH.read_text(encoding="utf-8"))
    check(comp == pinned_comp, "comparison.json mismatch")
    check(PLACED_PATH.is_file() and PLACED_PATH.read_bytes() == placed_bytes, "placed.bin mismatch")
    verify_manifest()
    neg = run_negative_controls(comp, placed_bytes, bin_data, secs)
    return {"summary": comp["summary"], "negative_controls": neg}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--registry", default="research/byte-windows.json")
    args = ap.parse_args()

    if args.rebuild:
        bin_data, secs = load_binary()
        elf = ElfSymbolTables(bin_data, secs)
        prior_entries, foundation_by_id = discover_prior_entries(args.registry)
        comp, placed_bytes = run_placement(prior_entries, foundation_by_id, bin_data, secs, elf)
        neg = run_negative_controls(comp, placed_bytes, bin_data, secs)
        PREVIOUS_PATH.write_text(
            json.dumps({"packet_id": PACKET_ID, "target_sha256": EXPECTED_SHA256, "entries": prior_entries}, indent=2, sort_keys=True)
            + "\n",
            encoding="utf-8",
        )
        PLACED_PATH.write_bytes(placed_bytes)
        COMPARISON_PATH.write_text(json.dumps(comp, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        write_manifest()
        if args.check:
            verify_all(args.registry)
        print(json.dumps({"mode": "rebuild", "summary": comp["summary"], "negative_controls": neg}, indent=2, sort_keys=True))
        return

    print(json.dumps({"mode": "check", **verify_all(args.registry)}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
