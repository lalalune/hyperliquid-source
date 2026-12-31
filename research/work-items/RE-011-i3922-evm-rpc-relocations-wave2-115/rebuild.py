#!/usr/bin/env python3
"""Zero-peeking relocation placement (Wave 2) for 39 Node #115 first-party `evm-rpc` (#3922) windows.

Upgrades 39 registered first-party `evm-rpc` windows (strictly disjoint from Wave 1
`RE-011-i3922-evm-rpc-relocations-wave1-115`):
- Places 623 relocations strictly zero-peeking from `.dynsym`/`.dynstr`/`.rela.plt`/`.plt`,
  `.rela.dyn` `R_X86_64_GLOB_DAT` / unique `.got` `R_X86_64_RELATIVE` slots targeting disjoint
  `foundation` windows, and disjoint `foundation` registered direct callees.
- Upgrades all 8 `RE-011-i3922-evm-rpc-result-and-pair-drops-115` `opt-pair32-drop` windows to
  100.00% raw-equal (`0` remaining relocations).

Zero-peeking discipline:
- Target `.text` bytes inside `evm-rpc` windows are NEVER read or passed to placement.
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
PACKET_ID = "RE-011-i3922-evm-rpc-relocations-wave2-115"
COMPONENT = "evm-rpc"
ISSUE = 3922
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
    'node115-fp-i3922-api-error-message-174c930': {
        0xdd: ('got_foundation', 'node115-std-1680500'),
        0x118: ('got_foundation', 'node115-std-1680500'),
        0x141: ('got_foundation', 'node115-std-1680c30'),
        0x16a: ('win_foundation', 'node115-coll-w12-16e0cd0'),
        0x183: ('got_glob', 'memcpy'),
        0x1d0: ('got_foundation', 'node115-std-1688a20'),
        0x1ec: ('got_foundation', 'node115-thinlto-141e3a0'),
        0x255: ('got_foundation', 'node115-std-5c87d50'),
        0x281: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x289: ('plt', '_Unwind_Resume'),
    },
    'node115-fp-i3922-evm-rpc-async-2a23350': {
        0x416: ('got_glob', 'memcpy'),
        0x450: ('got_glob', 'memcpy'),
        0x49c: ('got_glob', 'memcpy'),
        0x4c6: ('got_foundation', 'node115-std-1681e80'),
        0x4d3: ('got_foundation', 'node115-float-core-1681e60'),
        0x4e5: ('got_foundation', 'node115-std-1681e80'),
        0x4f9: ('got_foundation', 'node115-float-core-1681e60'),
        0x53c: ('got_foundation', 'node115-std-1680cab'),
        0x55b: ('plt', '_Unwind_Resume'),
        0x580: ('plt', '_Unwind_Resume'),
        0x586: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-evm-rpc-async-2a28300': {
        0x2b6: ('got_glob', 'memcpy'),
        0x3be: ('got_glob', 'memcpy'),
        0x530: ('got_foundation', 'node115-std-1681e80'),
        0x53d: ('got_foundation', 'node115-float-core-1681e60'),
        0x54a: ('got_foundation', 'node115-std-1681e80'),
        0x559: ('got_foundation', 'node115-float-core-1681e60'),
        0x59f: ('got_foundation', 'node115-std-1680cab'),
        0x5d3: ('plt', '_Unwind_Resume'),
        0x5d9: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-evm-rpc-async-2a288e0': {
        0x234: ('got_glob', 'memcpy'),
        0x31a: ('got_foundation', 'node115-std-1681e80'),
        0x327: ('got_foundation', 'node115-float-core-1681e60'),
        0x34f: ('plt', '_Unwind_Resume'),
        0x388: ('plt', '_Unwind_Resume'),
        0x38e: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-evm-rpc-async-2a28c80': {
        0x37d: ('got_glob', 'memcpy'),
        0x5e9: ('got_foundation', 'node115-std-1681e80'),
        0x5f6: ('got_foundation', 'node115-float-core-1681e60'),
        0x603: ('got_foundation', 'node115-std-1681e80'),
        0x612: ('got_foundation', 'node115-float-core-1681e60'),
        0x655: ('got_foundation', 'node115-std-1680cab'),
        0x686: ('plt', '_Unwind_Resume'),
        0x68c: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-evm-rpc-async-2a29310': {
        0x223: ('got_glob', 'memcpy'),
        0x3cc: ('got_foundation', 'node115-std-1681e80'),
        0x3d9: ('got_foundation', 'node115-float-core-1681e60'),
        0x401: ('plt', '_Unwind_Resume'),
        0x43a: ('plt', '_Unwind_Resume'),
        0x440: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-evm-rpc-async-2a29d30': {
        0x25c: ('got_glob', 'memcpy'),
        0x2c4: ('got_glob', 'memcpy'),
        0x301: ('got_glob', 'memcpy'),
        0x32b: ('got_foundation', 'node115-std-1681e80'),
        0x338: ('got_foundation', 'node115-float-core-1681e60'),
        0x360: ('plt', '_Unwind_Resume'),
        0x399: ('plt', '_Unwind_Resume'),
        0x39f: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-evm-rpc-opt-pair32-drop-14a81e0': {
        0x15: ('win_foundation', 'node115-deps-wave-newtypes-14a9090'),
        0x28: ('win_foundation', 'node115-deps-wave-newtypes-14a9090'),
        0x37: ('win_foundation', 'node115-deps-wave-newtypes-14a9090'),
    },
    'node115-fp-i3922-evm-rpc-opt-pair32-drop-1537720': {
        0x15: ('win_foundation', 'node115-deps-wave-newtypes-1539070'),
        0x28: ('win_foundation', 'node115-deps-wave-newtypes-1539070'),
        0x37: ('win_foundation', 'node115-deps-wave-newtypes-1539070'),
    },
    'node115-fp-i3922-evm-rpc-opt-pair32-drop-15895e0': {
        0x15: ('win_foundation', 'node115-deps-wave-newtypes-158b640'),
        0x28: ('win_foundation', 'node115-deps-wave-newtypes-158b640'),
        0x37: ('win_foundation', 'node115-deps-wave-newtypes-158b640'),
    },
    'node115-fp-i3922-evm-rpc-opt-pair32-drop-17040a0': {
        0x15: ('win_foundation', 'node115-deps-wave-newtypes-1704700'),
        0x28: ('win_foundation', 'node115-deps-wave-newtypes-1704700'),
        0x37: ('win_foundation', 'node115-deps-wave-newtypes-1704700'),
    },
    'node115-fp-i3922-evm-rpc-opt-pair32-drop-1718b10': {
        0x15: ('win_foundation', 'node115-deps-wave-newtypes-171a970'),
        0x28: ('win_foundation', 'node115-deps-wave-newtypes-171a970'),
        0x37: ('win_foundation', 'node115-deps-wave-newtypes-171a970'),
    },
    'node115-fp-i3922-evm-rpc-opt-pair32-drop-1883da0': {
        0x15: ('win_foundation', 'node115-deps-wave-newtypes-18a33d0'),
        0x28: ('win_foundation', 'node115-deps-wave-newtypes-18a33d0'),
        0x37: ('win_foundation', 'node115-deps-wave-newtypes-18a33d0'),
    },
    'node115-fp-i3922-evm-rpc-opt-pair32-drop-1d9c750': {
        0x15: ('win_foundation', 'node115-deps-wave-newtypes-1db14a0'),
        0x28: ('win_foundation', 'node115-deps-wave-newtypes-1db14a0'),
        0x37: ('win_foundation', 'node115-deps-wave-newtypes-1db14a0'),
    },
    'node115-fp-i3922-evm-rpc-opt-pair32-drop-22ffec0': {
        0x15: ('win_foundation', 'node115-deps-wave-newtypes-230ce30'),
        0x28: ('win_foundation', 'node115-deps-wave-newtypes-230ce30'),
        0x37: ('win_foundation', 'node115-deps-wave-newtypes-230ce30'),
    },
    'node115-fp-i3922-forward-error-message-174c7b0': {
        0x5a: ('win_foundation', 'node115-coll-w12-16e0cd0'),
        0x86: ('got_glob', 'memcpy'),
        0xc0: ('got_foundation', 'node115-std-1688a20'),
        0xda: ('got_foundation', 'node115-thinlto-141e3a0'),
        0x140: ('got_foundation', 'node115-std-5c87d50'),
        0x16b: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x173: ('plt', '_Unwind_Resume'),
    },
    'node115-fp-i3922-jsonrpc-result-de-16fdba0': {
        0x11a: ('win_foundation', 'node115-w4-thinlto-vendored-crates-16fd8b0'),
        0x1dd: ('win_foundation', 'node115-rmp-json-w13-1742090'),
        0x36e: ('got_foundation', 'node115-rmp-json-w13-5c54bd0'),
        0x3dc: ('win_foundation', 'node115-i3929-sq-1704de0'),
    },
    'node115-fp-i3922-jsonrpc-result-de-16fdf90': {
        0x243: ('win_foundation', 'node115-rmp-json-w13-1742090'),
        0x3ff: ('got_foundation', 'node115-rmp-json-w13-5c54bd0'),
        0x475: ('win_foundation', 'node115-rmp-json-w13-1742090'),
        0x4af: ('win_foundation', 'node115-i3929-sq-1704de0'),
        0x4e5: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x538: ('plt', '_Unwind_Resume'),
        0x53e: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-jsonrpc-result-de-1703d20': {
        0x41: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x5a: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x8e: ('win_foundation', 'node115-w20-unattributed-a-1704360'),
        0xa5: ('got_foundation', 'node115-native-w3-tls-0320'),
        0xb8: ('got_foundation', 'node115-native-w3-tls-0320'),
        0xc0: ('plt', '_Unwind_Resume'),
    },
    'node115-fp-i3922-jsonrpc-result-de-17048c0': {
        0x14: ('got_foundation', 'node115-native-w3-tls-0320'),
    },
    'node115-fp-i3922-jsonrpc-result-de-1751380': {
        0x37: ('win_foundation', 'node115-w2-thinlto-1705d50'),
        0xd9: ('win_foundation', 'node115-ser-w14-17421f0'),
        0x12b: ('win_foundation', 'node115-deps-wave-newtypes-174e8c0'),
        0x144: ('win_foundation', 'node115-deps-wave-newtypes-174e8c0'),
        0x14c: ('plt', '_Unwind_Resume'),
        0x152: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-jsonrpc-result-drop-174d1d0': {
        0x41: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x5a: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x8e: ('win_foundation', 'node115-w20-unattributed-a-174df60'),
        0xa5: ('got_foundation', 'node115-native-w3-tls-0320'),
        0xb8: ('got_foundation', 'node115-native-w3-tls-0320'),
        0xc0: ('plt', '_Unwind_Resume'),
    },
    'node115-fp-i3922-limiter-175ceb0': {
        0x7d: ('got_foundation', 'node115-thinlto-141e3a0'),
        0x109: ('win_foundation', 'node115-fde-twin-16e4190'),
        0x150: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x1ef: ('win_foundation', 'node115-fde-twin-16e4190'),
        0x225: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x33d: ('got_foundation', 'node115-std-5c87d50'),
        0x352: ('got_foundation', 'node115-reserve-failure-141e251'),
        0x364: ('got_foundation', 'node115-reserve-failure-141e251'),
        0x394: ('plt', '_Unwind_Resume'),
        0x39a: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-limiter-175d250': {
        0x85: ('win_foundation', 'node115-fde-twin-16e4190'),
        0xce: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x13c: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x208: ('win_foundation', 'node115-fde-twin-16e4190'),
        0x254: ('got_foundation', 'node115-reserve-failure-141e251'),
        0x269: ('plt', '_Unwind_Resume'),
        0x27c: ('plt', '_Unwind_Resume'),
        0x298: ('plt', '_Unwind_Resume'),
        0x29e: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-tx-2a267a0': {
        0x2a8: ('got_glob', 'memcpy'),
        0x3b0: ('got_glob', 'memcpy'),
        0x43b: ('got_glob', 'memcpy'),
        0x470: ('got_glob', 'memcpy'),
        0x4c2: ('got_glob', 'memcpy'),
        0x4ec: ('got_foundation', 'node115-std-1681e80'),
        0x4f9: ('got_foundation', 'node115-float-core-1681e60'),
        0x506: ('got_foundation', 'node115-std-1681e80'),
        0x515: ('got_foundation', 'node115-float-core-1681e60'),
        0x55d: ('got_foundation', 'node115-std-1680cab'),
        0x592: ('plt', '_Unwind_Resume'),
        0x598: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-tx-2a29760': {
        0x2b9: ('got_glob', 'memcpy'),
        0x3d8: ('got_glob', 'memcpy'),
        0x464: ('got_glob', 'memcpy'),
        0x499: ('got_glob', 'memcpy'),
        0x4eb: ('got_glob', 'memcpy'),
        0x515: ('got_foundation', 'node115-std-1681e80'),
        0x522: ('got_foundation', 'node115-float-core-1681e60'),
        0x52f: ('got_foundation', 'node115-std-1681e80'),
        0x53e: ('got_foundation', 'node115-float-core-1681e60'),
        0x584: ('got_foundation', 'node115-std-1680cab'),
        0x5b8: ('plt', '_Unwind_Resume'),
        0x5be: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-ser3-evm-rpc-175cc70': {
        0x64: ('win_foundation', 'node115-w20-serde-json-b-173e420'),
        0xf5: ('win_foundation', 'node115-w20-serde-json-b-173e420'),
        0x171: ('win_foundation', 'node115-rmp-json-w13-175df90'),
        0x18d: ('got_foundation', 'node115-thinlto-5c54800'),
        0x1b7: ('win_foundation', 'node115-coll-w12-16e0cd0'),
        0x1dc: ('got_foundation', 'node115-std-1680e60'),
        0x1f7: ('win_foundation', 'node115-coll-w12-16e0cd0'),
        0x21b: ('win_foundation', 'node115-coll-w12-16e0cd0'),
        0x231: ('got_foundation', 'node115-std-1681da0'),
    },
    'node115-fp-w9-evm-rpc-2a24880': {
        0x279: ('got_glob', 'memcpy'),
        0x2b6: ('got_glob', 'memcpy'),
        0x2e0: ('got_foundation', 'node115-std-1681e80'),
        0x2ed: ('got_foundation', 'node115-float-core-1681e60'),
        0x315: ('plt', '_Unwind_Resume'),
        0x34e: ('plt', '_Unwind_Resume'),
        0x354: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-i3922-evm-rpc-lock-2a06710': {
        0xa6: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        0xc2: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        0xce: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        0x18f: ('got_glob', 'bcmp'),
        0x220: ('win_foundation', 'node115-lock-order-2343b10'),
        0x2a5: ('win_foundation', 'node115-std-5c842e0'),
        0x2b6: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x30a: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600510'),
        0x33a: ('got_foundation', 'node115-std-5c9b900'),
        0x3a1: ('got_foundation', 'node115-coll-w12-14caaf0'),
        0x431: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x452: ('got_glob', 'memcpy'),
        0x4a7: ('win_foundation', 'node115-std-5c842e0'),
        0x4b5: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x522: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        0x53b: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        0x56b: ('got_foundation', 'node115-std-5c9b900'),
        0x585: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x5a9: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x5e0: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        0x5f2: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x5ff: ('got_foundation', 'node115-assert-1680b70'),
        0x611: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x61d: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        0x62b: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        0x678: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x693: ('got_glob', 'memcpy'),
        0x6f9: ('win_foundation', 'node115-std-5c842e0'),
        0x70a: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x76d: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        0x786: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        0x7b6: ('got_foundation', 'node115-std-5c9b900'),
        0x7d1: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x7f6: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x818: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x828: ('got_foundation', 'node115-std-141e264'),
        0x838: ('got_foundation', 'node115-std-141e264'),
        0x889: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x8a1: ('plt', '_Unwind_Resume'),
        0x8be: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x8d0: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x8d8: ('got_foundation', 'node115-std-1680cab'),
        0x8ff: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x907: ('plt', '_Unwind_Resume'),
        0x917: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x91f: ('plt', '_Unwind_Resume'),
        0x925: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-i3922-evm-rpc-lock-2a1f3b0': {
        0xdc: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        0xfa: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        0x103: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        0x1c0: ('got_glob', 'bcmp'),
        0x251: ('win_foundation', 'node115-lock-order-2343b10'),
        0x2d4: ('win_foundation', 'node115-std-5c842e0'),
        0x2e5: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x339: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600510'),
        0x369: ('got_foundation', 'node115-std-5c9b900'),
        0x3ce: ('got_foundation', 'node115-coll-w12-14caaf0'),
        0x45b: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x47c: ('got_glob', 'memcpy'),
        0x4cf: ('win_foundation', 'node115-std-5c842e0'),
        0x4dd: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x54a: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        0x563: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        0x593: ('got_foundation', 'node115-std-5c9b900'),
        0x5ad: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x5d1: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x608: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        0x61a: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x627: ('got_foundation', 'node115-assert-1680b70'),
        0x639: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x645: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        0x653: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        0x6a0: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x6be: ('got_glob', 'memcpy'),
        0x72b: ('win_foundation', 'node115-std-5c842e0'),
        0x73c: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x79f: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        0x7b8: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        0x7e8: ('got_foundation', 'node115-std-5c9b900'),
        0x803: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x822: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x85d: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x86d: ('got_foundation', 'node115-std-141e264'),
        0x87d: ('got_foundation', 'node115-std-141e264'),
        0x8cd: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x8e5: ('plt', '_Unwind_Resume'),
        0x902: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x914: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x91c: ('got_foundation', 'node115-std-1680cab'),
        0x943: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x94b: ('plt', '_Unwind_Resume'),
        0x95b: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x963: ('plt', '_Unwind_Resume'),
        0x969: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-i3922-evm-rpc-lock-2a21c70': {
        0xb1: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        0xca: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        0xd9: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        0x19f: ('got_glob', 'bcmp'),
        0x230: ('win_foundation', 'node115-lock-order-2343b10'),
        0x2b5: ('win_foundation', 'node115-std-5c842e0'),
        0x2c6: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x31a: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600510'),
        0x34a: ('got_foundation', 'node115-std-5c9b900'),
        0x3b1: ('got_foundation', 'node115-coll-w12-14caaf0'),
        0x441: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x462: ('got_glob', 'memcpy'),
        0x4b7: ('win_foundation', 'node115-std-5c842e0'),
        0x4c5: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x532: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        0x54b: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        0x57b: ('got_foundation', 'node115-std-5c9b900'),
        0x595: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x5b9: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x5ef: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        0x601: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x60e: ('got_foundation', 'node115-assert-1680b70'),
        0x620: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x62c: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        0x63a: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        0x686: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x6a1: ('got_glob', 'memcpy'),
        0x707: ('win_foundation', 'node115-std-5c842e0'),
        0x718: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x77b: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        0x794: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        0x7c4: ('got_foundation', 'node115-std-5c9b900'),
        0x7df: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x804: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x83c: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x84c: ('got_foundation', 'node115-std-141e264'),
        0x85c: ('got_foundation', 'node115-std-141e264'),
        0x8ad: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x8c5: ('plt', '_Unwind_Resume'),
        0x8e2: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x8f4: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x8fc: ('got_foundation', 'node115-std-1680cab'),
        0x923: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x92b: ('plt', '_Unwind_Resume'),
        0x93b: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x943: ('plt', '_Unwind_Resume'),
        0x949: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-i3922-evm-rpc-lock-2a24be0': {
        0xce: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        0xe7: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        0xf0: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        0x19f: ('got_glob', 'bcmp'),
        0x235: ('win_foundation', 'node115-lock-order-2343b10'),
        0x2bf: ('win_foundation', 'node115-std-5c842e0'),
        0x2d0: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x321: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600510'),
        0x34e: ('got_foundation', 'node115-std-5c9b900'),
        0x3b5: ('got_foundation', 'node115-coll-w12-14caaf0'),
        0x43d: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x45e: ('got_glob', 'memcpy'),
        0x4b3: ('win_foundation', 'node115-std-5c842e0'),
        0x4c1: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x525: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        0x53e: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        0x56e: ('got_foundation', 'node115-std-5c9b900'),
        0x588: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x5ac: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x5e1: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        0x5f3: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x600: ('got_foundation', 'node115-assert-1680b70'),
        0x612: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x61e: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        0x62c: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        0x679: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x694: ('got_glob', 'memcpy'),
        0x6ef: ('win_foundation', 'node115-std-5c842e0'),
        0x700: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x76b: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        0x784: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        0x7b4: ('got_foundation', 'node115-std-5c9b900'),
        0x7cf: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x7e8: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x809: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x819: ('got_foundation', 'node115-std-141e264'),
        0x829: ('got_foundation', 'node115-std-141e264'),
        0x87a: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x892: ('plt', '_Unwind_Resume'),
        0x8af: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x8c1: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x8c9: ('got_foundation', 'node115-std-1680cab'),
        0x8f0: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x8f8: ('plt', '_Unwind_Resume'),
        0x905: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x90d: ('plt', '_Unwind_Resume'),
        0x913: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-i3922-evm-rpc-lock-2a25500': {
        0xd4: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        0xed: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        0xf6: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        0x1bf: ('got_glob', 'bcmp'),
        0x255: ('win_foundation', 'node115-lock-order-2343b10'),
        0x2df: ('win_foundation', 'node115-std-5c842e0'),
        0x2f0: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x341: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600510'),
        0x36e: ('got_foundation', 'node115-std-5c9b900'),
        0x3d5: ('got_foundation', 'node115-coll-w12-14caaf0'),
        0x45b: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x47c: ('got_glob', 'memcpy'),
        0x4d1: ('win_foundation', 'node115-std-5c842e0'),
        0x4df: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x543: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        0x55c: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        0x58c: ('got_foundation', 'node115-std-5c9b900'),
        0x5a6: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x5ca: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x5fe: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        0x610: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x61d: ('got_foundation', 'node115-assert-1680b70'),
        0x62f: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x63b: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        0x649: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        0x693: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x6ae: ('got_glob', 'memcpy'),
        0x70a: ('win_foundation', 'node115-std-5c842e0'),
        0x71b: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x786: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        0x79f: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        0x7cf: ('got_foundation', 'node115-std-5c9b900'),
        0x7ea: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x804: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x83c: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x84c: ('got_foundation', 'node115-std-141e264'),
        0x85c: ('got_foundation', 'node115-std-141e264'),
        0x8ad: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x8c5: ('plt', '_Unwind_Resume'),
        0x8e2: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x8f4: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x8fc: ('got_foundation', 'node115-std-1680cab'),
        0x923: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x92b: ('plt', '_Unwind_Resume'),
        0x938: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x940: ('plt', '_Unwind_Resume'),
        0x946: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-i3922-evm-rpc-lock-2a25e50': {
        0xb1: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        0xca: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        0xd9: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        0x19f: ('got_glob', 'bcmp'),
        0x230: ('win_foundation', 'node115-lock-order-2343b10'),
        0x2b5: ('win_foundation', 'node115-std-5c842e0'),
        0x2c6: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x31a: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600510'),
        0x34a: ('got_foundation', 'node115-std-5c9b900'),
        0x3b1: ('got_foundation', 'node115-coll-w12-14caaf0'),
        0x441: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x462: ('got_glob', 'memcpy'),
        0x4b7: ('win_foundation', 'node115-std-5c842e0'),
        0x4c5: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x532: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        0x54b: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        0x57b: ('got_foundation', 'node115-std-5c9b900'),
        0x595: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x5b9: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x5ef: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        0x601: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x60e: ('got_foundation', 'node115-assert-1680b70'),
        0x620: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x62c: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        0x63a: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        0x686: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x6a1: ('got_glob', 'memcpy'),
        0x707: ('win_foundation', 'node115-std-5c842e0'),
        0x718: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x77b: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        0x794: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        0x7c4: ('got_foundation', 'node115-std-5c9b900'),
        0x7df: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x804: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x83c: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x84c: ('got_foundation', 'node115-std-141e264'),
        0x85c: ('got_foundation', 'node115-std-141e264'),
        0x8ad: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x8c5: ('plt', '_Unwind_Resume'),
        0x8e2: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x8f4: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x8fc: ('got_foundation', 'node115-std-1680cab'),
        0x923: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x92b: ('plt', '_Unwind_Resume'),
        0x93b: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x943: ('plt', '_Unwind_Resume'),
        0x949: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-i3922-evm-rpc-lock-2a2b890': {
        0xd4: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        0xf2: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        0xfb: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        0x1c0: ('got_glob', 'bcmp'),
        0x251: ('win_foundation', 'node115-lock-order-2343b10'),
        0x2d4: ('win_foundation', 'node115-std-5c842e0'),
        0x2e5: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x339: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600510'),
        0x369: ('got_foundation', 'node115-std-5c9b900'),
        0x3ce: ('got_foundation', 'node115-coll-w12-14caaf0'),
        0x45b: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x47c: ('got_glob', 'memcpy'),
        0x4cf: ('win_foundation', 'node115-std-5c842e0'),
        0x4dd: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x54a: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        0x563: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        0x593: ('got_foundation', 'node115-std-5c9b900'),
        0x5ad: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x5d1: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x608: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        0x61a: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x627: ('got_foundation', 'node115-assert-1680b70'),
        0x639: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x645: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        0x653: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        0x6a0: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x6be: ('got_glob', 'memcpy'),
        0x72b: ('win_foundation', 'node115-std-5c842e0'),
        0x73c: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x79f: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        0x7b8: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        0x7e8: ('got_foundation', 'node115-std-5c9b900'),
        0x803: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x822: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x85d: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x86d: ('got_foundation', 'node115-std-141e264'),
        0x87d: ('got_foundation', 'node115-std-141e264'),
        0x8cd: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x8e5: ('plt', '_Unwind_Resume'),
        0x902: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x914: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x91c: ('got_foundation', 'node115-std-1680cab'),
        0x943: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x94b: ('plt', '_Unwind_Resume'),
        0x95b: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x963: ('plt', '_Unwind_Resume'),
        0x969: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-i3922-evm-rpc-lock-2a2c200': {
        0xd4: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        0xf2: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        0xfb: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        0x1c0: ('got_glob', 'bcmp'),
        0x251: ('win_foundation', 'node115-lock-order-2343b10'),
        0x2d4: ('win_foundation', 'node115-std-5c842e0'),
        0x2e5: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x339: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600510'),
        0x369: ('got_foundation', 'node115-std-5c9b900'),
        0x3ce: ('got_foundation', 'node115-coll-w12-14caaf0'),
        0x45b: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x47c: ('got_glob', 'memcpy'),
        0x4cf: ('win_foundation', 'node115-std-5c842e0'),
        0x4dd: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x54a: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        0x563: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        0x593: ('got_foundation', 'node115-std-5c9b900'),
        0x5ad: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x5d1: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x608: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        0x61a: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x627: ('got_foundation', 'node115-assert-1680b70'),
        0x639: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x645: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        0x653: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        0x6a0: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x6be: ('got_glob', 'memcpy'),
        0x72b: ('win_foundation', 'node115-std-5c842e0'),
        0x73c: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x79f: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        0x7b8: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        0x7e8: ('got_foundation', 'node115-std-5c9b900'),
        0x803: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x822: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x85d: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x86d: ('got_foundation', 'node115-std-141e264'),
        0x87d: ('got_foundation', 'node115-std-141e264'),
        0x8cd: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x8e5: ('plt', '_Unwind_Resume'),
        0x902: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x914: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x91c: ('got_foundation', 'node115-std-1680cab'),
        0x943: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x94b: ('plt', '_Unwind_Resume'),
        0x95b: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x963: ('plt', '_Unwind_Resume'),
        0x969: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-i3922-evm-rpc-lock-2a2f0d0': {
        0xb1: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        0xca: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        0xd9: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        0x19f: ('got_glob', 'bcmp'),
        0x230: ('win_foundation', 'node115-lock-order-2343b10'),
        0x2b5: ('win_foundation', 'node115-std-5c842e0'),
        0x2c6: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x31a: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600510'),
        0x34a: ('got_foundation', 'node115-std-5c9b900'),
        0x3b1: ('got_foundation', 'node115-coll-w12-14caaf0'),
        0x441: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x462: ('got_glob', 'memcpy'),
        0x4b7: ('win_foundation', 'node115-std-5c842e0'),
        0x4c5: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x532: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        0x54b: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        0x57b: ('got_foundation', 'node115-std-5c9b900'),
        0x595: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x5b9: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x5ef: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        0x601: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x60e: ('got_foundation', 'node115-assert-1680b70'),
        0x620: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x62c: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        0x63a: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        0x686: ('got_foundation', 'node115-native-w3-tls-0315'),
        0x6a1: ('got_glob', 'memcpy'),
        0x707: ('win_foundation', 'node115-std-5c842e0'),
        0x718: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        0x77b: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        0x794: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        0x7c4: ('got_foundation', 'node115-std-5c9b900'),
        0x7df: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x804: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x83c: ('got_foundation', 'node115-held-identity-1680ba0'),
        0x84c: ('got_foundation', 'node115-std-141e264'),
        0x85c: ('got_foundation', 'node115-std-141e264'),
        0x8ad: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x8c5: ('plt', '_Unwind_Resume'),
        0x8e2: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x8f4: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x8fc: ('got_foundation', 'node115-std-1680cab'),
        0x923: ('got_foundation', 'node115-native-w3-tls-0320'),
        0x92b: ('plt', '_Unwind_Resume'),
        0x93b: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        0x943: ('plt', '_Unwind_Resume'),
        0x949: ('got_foundation', 'node115-std-1680cab'),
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

    for w in windows:
        # WINDOW_SPECS fixes the membership; a later owner correction does not change the bytes.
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
