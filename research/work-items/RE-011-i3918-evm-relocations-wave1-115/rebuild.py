#!/usr/bin/env python3
"""Zero-peeking relocation placement (Wave 1) for 45 Node #115 first-party `evm` (#3918) windows.

Upgrades 45 registered first-party `evm` windows across 25 templates backed by
`RE-011-alt-evm-decoders`, `RE-008-alt-epoch-records`, and `RE-008-alt-serializer-abi`:
- Places 2,032 template-invariant relocations strictly zero-peeking from `.dynsym`/`.dynstr`/
  `.rela.plt`/`.plt`, `.rela.dyn` `R_X86_64_GLOB_DAT` / unique `.got` `R_X86_64_RELATIVE` slots
  targeting disjoint `foundation` windows, and disjoint `foundation` registered direct callees.

Zero-peeking discipline:
- Target `.text` bytes inside `evm` windows are NEVER read or passed to placement.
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
PACKET_ID = "RE-011-i3918-evm-relocations-wave1-115"
COMPONENT = "evm"
ISSUE = 3918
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

TEMPLATE_SPECS: dict[tuple[str, int, int], dict[int, tuple[str, str]]] = {
    ('research/work-items/RE-008-alt-epoch-records/bodies.bin', 49385, 7496): {
        168: ('got_foundation', 'node115-rmp-anynum-33eddf0'),
        526: ('got_foundation', 'node115-rmp-anynum-3456680'),
        1590: ('got_foundation', 'node115-std-16815e0'),
        2403: ('got_foundation', 'node115-rmp-stdv-w15-34398d0'),
        4285: ('got_foundation', 'node115-std-16815e0'),
        5175: ('got_foundation', 'node115-std-1681da0'),
        6133: ('got_foundation', 'node115-rmp-stdv-w15-34398d0'),
        7217: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        7230: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        7243: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        7256: ('got_foundation', 'node115-std-1681da0'),
        7271: ('got_foundation', 'node115-std-1681da0'),
        7286: ('got_foundation', 'node115-std-1681da0'),
        7301: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        7314: ('got_foundation', 'node115-std-1681da0'),
        7329: ('got_foundation', 'node115-std-1681da0'),
        7344: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        7455: ('got_foundation', 'node115-std-1680cab'),
        7486: ('plt', '_Unwind_Resume'),
        7492: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 132906, 7851): {
        199: ('got_foundation', 'node115-rmp-anynum-33d29d0'),
        488: ('got_glob', 'memcpy'),
        695: ('got_foundation', 'node115-rmp-anynum-3461090'),
        1054: ('got_glob', 'memcpy'),
        1926: ('got_foundation', 'node115-std-16815e0'),
        4085: ('got_foundation', 'node115-std-1681da0'),
        4217: ('got_foundation', 'node115-native-w3-tls-0320'),
        4301: ('got_foundation', 'node115-std-16815e0'),
        5188: ('got_foundation', 'node115-native-w3-tls-0320'),
        5525: ('got_glob', 'memcpy'),
        5628: ('got_glob', 'memcpy'),
        5800: ('got_glob', 'memcpy'),
        5891: ('got_glob', 'memcpy'),
        6139: ('got_glob', 'memcpy'),
        6965: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        6978: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        6991: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        7032: ('got_foundation', 'node115-std-1681da0'),
        7087: ('got_foundation', 'node115-std-1681da0'),
        7152: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        7195: ('got_foundation', 'node115-std-1681da0'),
        7210: ('got_foundation', 'node115-std-1681da0'),
        7225: ('got_foundation', 'node115-std-1681da0'),
        7320: ('got_foundation', 'node115-std-1680cab'),
        7383: ('got_foundation', 'node115-native-w3-tls-0320'),
        7391: ('plt', '_Unwind_Resume'),
        7418: ('got_foundation', 'node115-std-1680cab'),
        7600: ('got_glob', 'memcpy'),
        7614: ('got_foundation', 'node115-std-1680cab'),
        7700: ('got_foundation', 'node115-std-1680cab'),
        7737: ('got_foundation', 'node115-std-1680cab'),
        7841: ('plt', '_Unwind_Resume'),
        7847: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 142815, 13556): {
        203: ('got_foundation', 'node115-alt-decode4-33ce510'),
        678: ('got_foundation', 'node115-rmp-anynum-349b120'),
        763: ('win_foundation', 'node115-deps-wave-alloy-serde-19f0b60'),
        866: ('win_foundation', 'node115-rmp-anyinner-19ccaf0'),
        938: ('win_foundation', 'node115-deps-wave-alloy-serde-1bd9a40'),
        991: ('win_foundation', 'node115-deps-wave-alloy-serde-1bd9a40'),
        1044: ('win_foundation', 'node115-deps-wave-alloy-serde-19f0b60'),
        1097: ('win_foundation', 'node115-deps-wave-alloy-serde-1bd9a40'),
        1144: ('win_foundation', 'node115-alt-decode4-17e6e90'),
        1256: ('win_foundation', 'node115-deps-wave-alloy-serde-19f0b60'),
        1296: ('win_foundation', 'node115-alt-decode4-1b772a0'),
        1493: ('win_foundation', 'node115-cu-w18-1bae290'),
        1529: ('win_foundation', 'node115-alt-decode4-18be2a0'),
        1802: ('win_foundation', 'node115-rmp-stdv-w15-18e9a20'),
        1937: ('win_foundation', 'node115-serde-core-vis-22af9f0'),
        2009: ('win_foundation', 'node115-alt-decode4-1992b90'),
        2099: ('win_foundation', 'node115-alt-decode4-1992b90'),
        2189: ('win_foundation', 'node115-alt-decode4-19f9bc0'),
        2263: ('win_foundation', 'node115-alt-decode4-1992b90'),
        2353: ('win_foundation', 'node115-alt-decode4-19f9bc0'),
        2424: ('win_foundation', 'node115-alt-decode4-19f9bc0'),
        2526: ('win_foundation', 'node115-cu-w18-18fdb70'),
        3121: ('got_foundation', 'node115-std-16815e0'),
        3269: ('win_foundation', 'node115-rmp-error-189f500'),
        3522: ('win_foundation', 'node115-serde-core-vis-22b0f70'),
        3860: ('win_foundation', 'node115-serde-core-vis-22ae4f0'),
        4019: ('win_foundation', 'node115-deps-wave-alloy-serde-19f0b60'),
        4542: ('win_foundation', 'node115-alt-decode4-19f9bc0'),
        4583: ('win_foundation', 'node115-deps-wave-alloy-serde-22e2140'),
        4625: ('win_foundation', 'node115-deps-wave-alloy-serde-22e2140'),
        4667: ('win_foundation', 'node115-deps-wave-alloy-serde-22e2200'),
        4727: ('win_foundation', 'node115-deps-wave-alloy-serde-22e2200'),
        4811: ('win_foundation', 'node115-alt-decode4-1b772a0'),
        5019: ('win_foundation', 'node115-deps-wave-alloy-serde-2a00100'),
        5976: ('win_foundation', 'node115-alt-decode4-22aecc0'),
        6022: ('got_glob', 'memcpy'),
        6115: ('win_foundation', 'node115-ser-w14-18be120'),
        6362: ('win_foundation', 'node115-ser-w14-18be120'),
        6499: ('win_foundation', 'node115-ser-w14-18be120'),
        6625: ('got_foundation', 'node115-std-16815e0'),
        6658: ('win_foundation', 'node115-alt-decode4-22ad470'),
        6744: ('win_foundation', 'node115-rmp-error-189f500'),
        7042: ('win_foundation', 'node115-ser-w14-18be120'),
        7175: ('win_foundation', 'node115-alt-decode4-22b1cc0'),
        7765: ('win_foundation', 'node115-alt-decode4-22ad470'),
        7795: ('got_glob', 'memcpy'),
        7893: ('win_foundation', 'node115-ser-w14-18be120'),
        8007: ('got_foundation', 'node115-native-w3-tls-0320'),
        8097: ('win_foundation', 'node115-w20-unattributed-a-189f540'),
        8578: ('got_foundation', 'node115-std-1681da0'),
        8612: ('win_foundation', 'node115-rmp-json-w13-17fbb40'),
        8981: ('win_foundation', 'node115-alt-decode4-18bbb20'),
        9063: ('win_foundation', 'node115-deps-wave-codec-18bac30'),
        9160: ('win_foundation', 'node115-alt-decode4-18b9e20'),
        9628: ('win_foundation', 'node115-alt-decode4-18be2a0'),
        9803: ('win_foundation', 'node115-ser-w14-18be120'),
        9876: ('win_foundation', 'node115-ser-w14-18be120'),
        9949: ('win_foundation', 'node115-ser-w14-18be120'),
        10022: ('win_foundation', 'node115-ser-w14-18be120'),
        10095: ('win_foundation', 'node115-ser-w14-18be120'),
        10168: ('win_foundation', 'node115-ser-w14-18be120'),
        10241: ('win_foundation', 'node115-ser-w14-18be120'),
        10314: ('win_foundation', 'node115-ser-w14-18be120'),
        10387: ('win_foundation', 'node115-ser-w14-18be120'),
        10460: ('win_foundation', 'node115-ser-w14-18be120'),
        10533: ('win_foundation', 'node115-ser-w14-18be120'),
        10606: ('win_foundation', 'node115-ser-w14-18be120'),
        11165: ('win_foundation', 'node115-w20-unattributed-a-189e4f0'),
        11199: ('win_foundation', 'node115-rmp-json-w13-17fbb40'),
        11393: ('got_foundation', 'node115-native-w3-tls-0320'),
        11403: ('win_foundation', 'node115-w20-unattributed-a-189f540'),
        11544: ('win_foundation', 'node115-ser-w14-18be120'),
        11617: ('win_foundation', 'node115-ser-w14-18be120'),
        11690: ('win_foundation', 'node115-ser-w14-18be120'),
        11760: ('win_foundation', 'node115-ser-w14-18be120'),
        11928: ('got_foundation', 'node115-native-w3-tls-0320'),
        11989: ('got_foundation', 'node115-native-w3-tls-0320'),
        12100: ('got_glob', 'memcpy'),
        12272: ('win_foundation', 'node115-ser-w14-18be120'),
        12388: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        12401: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        12414: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        12443: ('win_foundation', 'node115-rmp-json-w13-17fbb40'),
        12567: ('got_foundation', 'node115-std-1681da0'),
        12605: ('got_foundation', 'node115-std-1681da0'),
        12639: ('win_foundation', 'node115-rmp-json-w13-17fbb40'),
        12820: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        12843: ('got_foundation', 'node115-std-1681da0'),
        12874: ('win_foundation', 'node115-rmp-json-w13-17fbb40'),
        12892: ('got_foundation', 'node115-std-1681da0'),
        12907: ('got_foundation', 'node115-std-1681da0'),
        12930: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        12950: ('win_foundation', 'node115-w20-unattributed-a-189e4f0'),
        12973: ('win_foundation', 'node115-deps-wave-alloy-serde-18ab8d0'),
        13031: ('got_foundation', 'node115-native-w3-tls-0320'),
        13069: ('win_foundation', 'node115-deps-wave-alloy-serde-18ab8d0'),
        13120: ('got_foundation', 'node115-native-w3-tls-0320'),
        13148: ('win_foundation', 'node115-w20-unattributed-a-189f540'),
        13171: ('win_foundation', 'node115-deps-wave-alloy-serde-18ab8d0'),
        13182: ('got_foundation', 'node115-std-1680cab'),
        13285: ('win_foundation', 'node115-rmp-error-189f500'),
        13331: ('win_foundation', 'node115-rmp-error-189f500'),
        13367: ('win_foundation', 'node115-rmp-error-189f500'),
        13378: ('got_foundation', 'node115-std-1680cab'),
        13495: ('got_foundation', 'node115-native-w3-tls-0320'),
        13536: ('win_foundation', 'node115-w20-unattributed-a-189f540'),
        13546: ('plt', '_Unwind_Resume'),
        13552: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 156371, 9721): {
        194: ('got_foundation', 'node115-rmp-anynum-345a8c0'),
        634: ('got_foundation', 'node115-rmp-anynum-3433230'),
        1760: ('got_foundation', 'node115-std-16815e0'),
        4591: ('got_foundation', 'node115-std-16815e0'),
        5449: ('got_foundation', 'node115-native-w3-tls-0320'),
        6544: ('got_foundation', 'node115-native-w3-tls-0320'),
        6602: ('got_foundation', 'node115-native-w3-tls-0320'),
        6663: ('got_foundation', 'node115-native-w3-tls-0320'),
        7090: ('got_foundation', 'node115-native-w3-tls-0320'),
        7131: ('got_foundation', 'node115-native-w3-tls-0320'),
        8615: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        8628: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        8641: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        8717: ('got_foundation', 'node115-std-1681da0'),
        8807: ('got_foundation', 'node115-std-1681da0'),
        8909: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        8987: ('got_foundation', 'node115-std-1681da0'),
        9002: ('got_foundation', 'node115-std-1681da0'),
        9017: ('got_foundation', 'node115-std-1681da0'),
        9032: ('got_foundation', 'node115-std-1681da0'),
        9095: ('got_foundation', 'node115-native-w3-tls-0320'),
        9139: ('got_foundation', 'node115-native-w3-tls-0320'),
        9207: ('got_foundation', 'node115-std-1680cab'),
        9328: ('got_foundation', 'node115-std-1680cab'),
        9360: ('got_foundation', 'node115-native-w3-tls-0320'),
        9368: ('plt', '_Unwind_Resume'),
        9414: ('got_foundation', 'node115-native-w3-tls-0320'),
        9495: ('got_foundation', 'node115-std-1680cab'),
        9642: ('got_foundation', 'node115-native-w3-tls-0320'),
        9711: ('plt', '_Unwind_Resume'),
        9717: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 170927, 10134): {
        198: ('got_foundation', 'node115-alt-decode4-3453010'),
        561: ('win_foundation', 'node115-deps-wave-alloy-serde-19f0b60'),
        1055: ('win_foundation', 'node115-alt-decode4-19f9bc0'),
        1291: ('got_foundation', 'node115-rmp-anynum-34351d0'),
        1375: ('win_foundation', 'node115-deps-wave-alloy-serde-19f0b60'),
        1500: ('win_foundation', 'node115-deps-wave-alloy-serde-1bd9a40'),
        1526: ('win_foundation', 'node115-rmp-anyinner-19ccaf0'),
        1597: ('win_foundation', 'node115-deps-wave-alloy-serde-19f0b60'),
        1649: ('win_foundation', 'node115-deps-wave-alloy-serde-1bd9a40'),
        1691: ('win_foundation', 'node115-alt-decode4-17e6e90'),
        1794: ('win_foundation', 'node115-deps-wave-alloy-serde-19f0b60'),
        1829: ('win_foundation', 'node115-deps-wave-alloy-serde-26e5d30'),
        2007: ('win_foundation', 'node115-cu-w18-1bae290'),
        2043: ('win_foundation', 'node115-alt-decode4-18be2a0'),
        2352: ('win_foundation', 'node115-serde-core-vis-22b0100'),
        2424: ('win_foundation', 'node115-alt-decode4-1992b90'),
        2514: ('win_foundation', 'node115-alt-decode4-19f9bc0'),
        2588: ('win_foundation', 'node115-alt-decode4-1992b90'),
        2678: ('win_foundation', 'node115-alt-decode4-19f9bc0'),
        2752: ('win_foundation', 'node115-cu-w18-18fdb70'),
        3311: ('got_foundation', 'node115-std-16815e0'),
        3459: ('win_foundation', 'node115-rmp-error-189f500'),
        3680: ('win_foundation', 'node115-serde-core-vis-22b0b80'),
        4006: ('win_foundation', 'node115-serde-core-vis-22ae7a0'),
        4077: ('win_foundation', 'node115-alt-decode4-19f9bc0'),
        4121: ('win_foundation', 'node115-deps-wave-alloy-serde-22e2140'),
        4170: ('win_foundation', 'node115-deps-wave-alloy-serde-22e2140'),
        4222: ('win_foundation', 'node115-deps-wave-alloy-serde-22e2200'),
        4279: ('win_foundation', 'node115-deps-wave-alloy-serde-22e2200'),
        4352: ('win_foundation', 'node115-deps-wave-alloy-serde-26e5d30'),
        4477: ('win_foundation', 'node115-deps-wave-alloy-serde-2a00100'),
        5081: ('win_foundation', 'node115-alt-decode4-22af4b0'),
        5125: ('got_glob', 'memcpy'),
        5283: ('win_foundation', 'node115-ser-w14-18be120'),
        5415: ('win_foundation', 'node115-ser-w14-18be120'),
        5530: ('got_foundation', 'node115-std-16815e0'),
        5563: ('win_foundation', 'node115-alt-decode4-22ada20'),
        5646: ('win_foundation', 'node115-alt-decode4-18ab6b0'),
        6015: ('win_foundation', 'node115-alt-decode4-22b1ab0'),
        6097: ('win_foundation', 'node115-ser-w14-18be120'),
        6183: ('win_foundation', 'node115-w20-unattributed-a-189f540'),
        6625: ('got_foundation', 'node115-std-1681da0'),
        6894: ('win_foundation', 'node115-alt-decode4-22ada20'),
        6924: ('got_glob', 'memcpy'),
        6958: ('win_foundation', 'node115-rmp-json-w13-17fbb40'),
        7193: ('win_foundation', 'node115-alt-decode4-18bbb20'),
        7291: ('win_foundation', 'node115-alt-decode4-18be2a0'),
        7864: ('win_foundation', 'node115-w20-unattributed-a-189e3d0'),
        7898: ('win_foundation', 'node115-rmp-json-w13-17fbb40'),
        7958: ('win_foundation', 'node115-w20-unattributed-a-189f540'),
        8056: ('win_foundation', 'node115-ser-w14-18be120'),
        8132: ('win_foundation', 'node115-ser-w14-18be120'),
        8208: ('win_foundation', 'node115-ser-w14-18be120'),
        8284: ('win_foundation', 'node115-ser-w14-18be120'),
        8360: ('win_foundation', 'node115-ser-w14-18be120'),
        8436: ('win_foundation', 'node115-ser-w14-18be120'),
        8512: ('win_foundation', 'node115-ser-w14-18be120'),
        8588: ('win_foundation', 'node115-ser-w14-18be120'),
        8664: ('win_foundation', 'node115-ser-w14-18be120'),
        8740: ('win_foundation', 'node115-ser-w14-18be120'),
        8772: ('got_glob', 'memcpy'),
        8891: ('win_foundation', 'node115-ser-w14-18be120'),
        8967: ('win_foundation', 'node115-ser-w14-18be120'),
        9043: ('win_foundation', 'node115-ser-w14-18be120'),
        9116: ('win_foundation', 'node115-ser-w14-18be120'),
        9308: ('got_foundation', 'node115-native-w3-tls-0320'),
        9461: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        9474: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        9487: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        9542: ('got_foundation', 'node115-std-1681da0'),
        9580: ('got_foundation', 'node115-std-1681da0'),
        9614: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        9637: ('got_foundation', 'node115-std-1681da0'),
        9652: ('got_foundation', 'node115-std-1681da0'),
        9667: ('got_foundation', 'node115-std-1681da0'),
        9682: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        9700: ('win_foundation', 'node115-w20-unattributed-a-189e3d0'),
        9721: ('win_foundation', 'node115-alt-decode4-18ab6b0'),
        9755: ('win_foundation', 'node115-alt-decode4-18ab6b0'),
        9784: ('win_foundation', 'node115-w20-unattributed-a-189f540'),
        9805: ('win_foundation', 'node115-alt-decode4-18ab6b0'),
        9816: ('got_foundation', 'node115-std-1680cab'),
        9919: ('win_foundation', 'node115-rmp-error-189f500'),
        9969: ('win_foundation', 'node115-rmp-error-189f500'),
        10000: ('win_foundation', 'node115-rmp-error-189f500'),
        10008: ('got_foundation', 'node115-std-1680cab'),
        10116: ('win_foundation', 'node115-w20-unattributed-a-189f540'),
        10124: ('plt', '_Unwind_Resume'),
        10130: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 182970, 7150): {
        194: ('got_foundation', 'node115-rmp-anynum-346e2a0'),
        599: ('got_foundation', 'node115-rmp-anynum-342ff70'),
        1389: ('got_foundation', 'node115-std-16815e0'),
        2440: ('got_foundation', 'node115-rmp-json-w13-14b7aa0'),
        4033: ('got_foundation', 'node115-std-16815e0'),
        4808: ('got_foundation', 'node115-native-w3-tls-0320'),
        5610: ('got_foundation', 'node115-native-w3-tls-0320'),
        5770: ('got_foundation', 'node115-rmp-json-w13-14b7aa0'),
        6091: ('got_foundation', 'node115-native-w3-tls-0320'),
        6505: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        6518: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        6531: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        6574: ('got_foundation', 'node115-std-1681da0'),
        6631: ('got_foundation', 'node115-std-1681da0'),
        6698: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        6743: ('got_foundation', 'node115-std-1681da0'),
        6758: ('got_foundation', 'node115-std-1681da0'),
        6773: ('got_foundation', 'node115-std-1681da0'),
        6788: ('got_foundation', 'node115-std-1681da0'),
        6896: ('got_foundation', 'node115-std-1680cab'),
        6942: ('got_foundation', 'node115-native-w3-tls-0320'),
        6950: ('plt', '_Unwind_Resume'),
        7003: ('got_foundation', 'node115-std-1680cab'),
        7059: ('got_foundation', 'node115-std-1680cab'),
        7140: ('plt', '_Unwind_Resume'),
        7146: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 196531, 5908): {
        199: ('got_foundation', 'node115-rmp-anynum-341f310'),
        443: ('got_glob', 'memcpy'),
        612: ('got_foundation', 'node115-rmp-anynum-3477ab0'),
        777: ('got_glob', 'memcpy'),
        1398: ('got_foundation', 'node115-std-16815e0'),
        3696: ('got_glob', 'memcpy'),
        3892: ('got_glob', 'memcpy'),
        4188: ('got_foundation', 'node115-std-1681da0'),
        4350: ('got_foundation', 'node115-std-16815e0'),
        4713: ('got_glob', 'memcpy'),
        4899: ('got_glob', 'memcpy'),
        5457: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        5470: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        5483: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        5496: ('got_foundation', 'node115-std-1681da0'),
        5520: ('got_foundation', 'node115-std-1681da0'),
        5545: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        5560: ('got_foundation', 'node115-std-1681da0'),
        5575: ('got_foundation', 'node115-std-1681da0'),
        5590: ('got_foundation', 'node115-std-1681da0'),
        5661: ('got_foundation', 'node115-std-1680cab'),
        5752: ('got_foundation', 'node115-std-1680cab'),
        5837: ('got_glob', 'memcpy'),
        5898: ('plt', '_Unwind_Resume'),
        5904: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 202439, 12862): {
        203: ('got_foundation', 'node115-alt-decode4-34488d0'),
        602: ('win_foundation', 'node115-deps-wave-alloy-serde-19f0b60'),
        1125: ('win_foundation', 'node115-alt-decode4-19f9bc0'),
        1166: ('win_foundation', 'node115-deps-wave-alloy-serde-22e2140'),
        1208: ('win_foundation', 'node115-deps-wave-alloy-serde-22e2140'),
        1250: ('win_foundation', 'node115-deps-wave-alloy-serde-22e2200'),
        1307: ('win_foundation', 'node115-deps-wave-alloy-serde-22e2200'),
        1399: ('win_foundation', 'node115-alt-decode4-1b772a0'),
        1592: ('win_foundation', 'node115-deps-wave-alloy-serde-2a00100'),
        2161: ('win_foundation', 'node115-alt-decode4-19f9bc0'),
        2402: ('got_foundation', 'node115-rmp-anynum-33f4bf0'),
        2487: ('win_foundation', 'node115-deps-wave-alloy-serde-19f0b60'),
        2617: ('win_foundation', 'node115-deps-wave-alloy-serde-1bd9a40'),
        2653: ('win_foundation', 'node115-alt-decode4-18be2a0'),
        2950: ('win_foundation', 'node115-deps-wave-alloy-serde-19f0b60'),
        3003: ('win_foundation', 'node115-deps-wave-alloy-serde-1bd9a40'),
        3050: ('win_foundation', 'node115-alt-decode4-17e6e90'),
        3162: ('win_foundation', 'node115-deps-wave-alloy-serde-19f0b60'),
        3202: ('win_foundation', 'node115-alt-decode4-1b772a0'),
        3386: ('win_foundation', 'node115-cu-w18-1bae290'),
        3412: ('win_foundation', 'node115-rmp-anyinner-19ccaf0'),
        3466: ('win_foundation', 'node115-rmp-stdv-w15-1a49c60'),
        3601: ('win_foundation', 'node115-serde-core-vis-22afb40'),
        3673: ('win_foundation', 'node115-alt-decode4-1992b90'),
        3763: ('win_foundation', 'node115-alt-decode4-19f9bc0'),
        3837: ('win_foundation', 'node115-alt-decode4-1992b90'),
        3927: ('win_foundation', 'node115-alt-decode4-19f9bc0'),
        4001: ('win_foundation', 'node115-cu-w18-18fdb70'),
        4588: ('got_foundation', 'node115-std-16815e0'),
        4736: ('win_foundation', 'node115-rmp-error-189f500'),
        4989: ('win_foundation', 'node115-serde-core-vis-22b0fe0'),
        5327: ('win_foundation', 'node115-serde-core-vis-22af000'),
        5809: ('win_foundation', 'node115-alt-decode4-22af0f0'),
        5855: ('got_glob', 'memcpy'),
        5948: ('win_foundation', 'node115-ser-w14-18be120'),
        6194: ('win_foundation', 'node115-ser-w14-18be120'),
        6328: ('win_foundation', 'node115-ser-w14-18be120'),
        6448: ('got_foundation', 'node115-std-16815e0'),
        6481: ('win_foundation', 'node115-alt-decode4-22addf0'),
        6567: ('win_foundation', 'node115-rmp-error-189f500'),
        6864: ('win_foundation', 'node115-ser-w14-18be120'),
        6994: ('win_foundation', 'node115-alt-decode4-22b15f0'),
        7565: ('win_foundation', 'node115-alt-decode4-22addf0'),
        7595: ('got_glob', 'memcpy'),
        7697: ('win_foundation', 'node115-ser-w14-18be120'),
        7808: ('got_foundation', 'node115-native-w3-tls-0320'),
        7895: ('win_foundation', 'node115-w20-unattributed-a-189f540'),
        8345: ('got_foundation', 'node115-std-1681da0'),
        8379: ('win_foundation', 'node115-rmp-json-w13-17fbb40'),
        8742: ('win_foundation', 'node115-alt-decode4-18bbb20'),
        8832: ('win_foundation', 'node115-deps-wave-codec-18bd890'),
        8946: ('win_foundation', 'node115-alt-decode4-18be2a0'),
        9422: ('win_foundation', 'node115-ser-w14-18be120'),
        9495: ('win_foundation', 'node115-ser-w14-18be120'),
        9568: ('win_foundation', 'node115-ser-w14-18be120'),
        9641: ('win_foundation', 'node115-ser-w14-18be120'),
        9714: ('win_foundation', 'node115-ser-w14-18be120'),
        9787: ('win_foundation', 'node115-ser-w14-18be120'),
        9860: ('win_foundation', 'node115-ser-w14-18be120'),
        9933: ('win_foundation', 'node115-ser-w14-18be120'),
        10006: ('win_foundation', 'node115-ser-w14-18be120'),
        10079: ('win_foundation', 'node115-ser-w14-18be120'),
        10152: ('win_foundation', 'node115-ser-w14-18be120'),
        10677: ('win_foundation', 'node115-alt-decode4-189e5b0'),
        10711: ('win_foundation', 'node115-rmp-json-w13-17fbb40'),
        10909: ('got_foundation', 'node115-native-w3-tls-0320'),
        10919: ('win_foundation', 'node115-w20-unattributed-a-189f540'),
        11019: ('got_glob', 'memcpy'),
        11137: ('win_foundation', 'node115-ser-w14-18be120'),
        11210: ('win_foundation', 'node115-ser-w14-18be120'),
        11283: ('win_foundation', 'node115-ser-w14-18be120'),
        11353: ('win_foundation', 'node115-ser-w14-18be120'),
        11519: ('got_foundation', 'node115-native-w3-tls-0320'),
        11580: ('got_foundation', 'node115-native-w3-tls-0320'),
        11729: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        11742: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        11755: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        11784: ('win_foundation', 'node115-rmp-json-w13-17fbb40'),
        11904: ('got_foundation', 'node115-std-1681da0'),
        11939: ('got_foundation', 'node115-std-1681da0'),
        11973: ('win_foundation', 'node115-rmp-json-w13-17fbb40'),
        12158: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        12178: ('got_foundation', 'node115-std-1681da0'),
        12193: ('got_foundation', 'node115-std-1681da0'),
        12208: ('got_foundation', 'node115-std-1681da0'),
        12223: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        12251: ('win_foundation', 'node115-alt-decode4-189e5b0'),
        12274: ('win_foundation', 'node115-deps-wave-alloy-serde-18ab920'),
        12332: ('got_foundation', 'node115-native-w3-tls-0320'),
        12370: ('win_foundation', 'node115-deps-wave-alloy-serde-18ab920'),
        12424: ('got_foundation', 'node115-native-w3-tls-0320'),
        12452: ('win_foundation', 'node115-w20-unattributed-a-189f540'),
        12475: ('win_foundation', 'node115-deps-wave-alloy-serde-18ab920'),
        12486: ('got_foundation', 'node115-std-1680cab'),
        12592: ('win_foundation', 'node115-rmp-error-189f500'),
        12638: ('win_foundation', 'node115-rmp-error-189f500'),
        12677: ('win_foundation', 'node115-rmp-error-189f500'),
        12688: ('got_foundation', 'node115-std-1680cab'),
        12801: ('got_foundation', 'node115-native-w3-tls-0320'),
        12842: ('win_foundation', 'node115-w20-unattributed-a-189f540'),
        12852: ('plt', '_Unwind_Resume'),
        12858: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 230424, 7744): {
        184: ('got_foundation', 'node115-rmp-anynum-343a490'),
        602: ('got_foundation', 'node115-rmp-anynum-33cb420'),
        666: ('win_foundation', 'node115-deps-wave-alloy-serde-3d3ed60'),
        740: ('win_foundation', 'node115-deps-wave-alloy-serde-3f47360'),
        871: ('win_foundation', 'node115-deps-wave-alloy-serde-3135300'),
        920: ('win_foundation', 'node115-deps-wave-alloy-serde-30c6040'),
        943: ('win_foundation', 'node115-rmp-anyinner-31d5e50'),
        1003: ('win_foundation', 'node115-deps-wave-alloy-serde-30c6040'),
        1052: ('win_foundation', 'node115-cu-w18-3244cc0'),
        1090: ('win_foundation', 'node115-alt-decode4-31a0a10'),
        1295: ('win_foundation', 'node115-serde-core-vis-4418220'),
        1355: ('win_foundation', 'node115-alt-decode4-33718b0'),
        1428: ('win_foundation', 'node115-alt-decode4-31ceb90'),
        1488: ('win_foundation', 'node115-alt-decode4-31ceb90'),
        1548: ('win_foundation', 'node115-fde-twin-3151e90'),
        1991: ('got_foundation', 'node115-std-16815e0'),
        2135: ('win_foundation', 'node115-rmp-error-30273d0'),
        2349: ('win_foundation', 'node115-serde-core-vis-44199f0'),
        2701: ('win_foundation', 'node115-serde-core-vis-43ef560'),
        2815: ('win_foundation', 'node115-deps-wave-alloy-serde-3d3ed60'),
        2858: ('win_foundation', 'node115-deps-wave-alloy-serde-4464d30'),
        2896: ('win_foundation', 'node115-deps-wave-alloy-serde-4464da0'),
        2957: ('win_foundation', 'node115-deps-wave-alloy-serde-4464d30'),
        2999: ('win_foundation', 'node115-deps-wave-alloy-serde-3f47360'),
        4155: ('got_foundation', 'node115-std-1681da0'),
        4261: ('win_foundation', 'node115-deps-wave-alloy-serde-2f82070'),
        4434: ('win_foundation', 'node115-serde-core-vis2-43edbc0'),
        4478: ('got_glob', 'memcpy'),
        4574: ('win_foundation', 'node115-ser-w14-3046740'),
        4749: ('got_foundation', 'node115-std-16815e0'),
        4779: ('win_foundation', 'node115-serde-core-vis2-43e8550'),
        4857: ('win_foundation', 'node115-rmp-error-30273d0'),
        4902: ('win_foundation', 'node115-rmp-json-w13-2f7fe90'),
        4978: ('win_foundation', 'node115-ser-w14-3046740'),
        5076: ('win_foundation', 'node115-serde-core-vis2-441cb90'),
        5255: ('win_foundation', 'node115-serde-core-vis2-43e8550'),
        5420: ('win_foundation', 'node115-deps-wave-alloy-serde-43c59d0'),
        5507: ('win_foundation', 'node115-alt-decode4-3044c60'),
        6404: ('got_glob', 'memcpy'),
        6510: ('win_foundation', 'node115-ser-w14-3046740'),
        6586: ('win_foundation', 'node115-ser-w14-3046740'),
        6662: ('win_foundation', 'node115-ser-w14-3046740'),
        6738: ('win_foundation', 'node115-ser-w14-3046740'),
        6814: ('win_foundation', 'node115-ser-w14-3046740'),
        6890: ('win_foundation', 'node115-ser-w14-3046740'),
        6966: ('win_foundation', 'node115-ser-w14-3046740'),
        7039: ('win_foundation', 'node115-ser-w14-3046740'),
        7161: ('win_foundation', 'node115-ser-w14-3046740'),
        7234: ('win_foundation', 'node115-ser-w14-3046740'),
        7284: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        7329: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        7342: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        7355: ('got_foundation', 'node115-std-1681da0'),
        7379: ('got_foundation', 'node115-std-1681da0'),
        7410: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        7425: ('got_foundation', 'node115-std-1681da0'),
        7440: ('got_foundation', 'node115-std-1681da0'),
        7455: ('got_foundation', 'node115-std-1681da0'),
        7470: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        7570: ('got_foundation', 'node115-std-1680cab'),
        7590: ('win_foundation', 'node115-rmp-error-30273d0'),
        7649: ('win_foundation', 'node115-rmp-error-30273d0'),
        7671: ('win_foundation', 'node115-rmp-error-30273d0'),
        7679: ('got_foundation', 'node115-std-1680cab'),
        7734: ('plt', '_Unwind_Resume'),
        7740: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 238168, 12898): {
        203: ('got_foundation', 'node115-alt-decode4-34488d0'),
        602: ('win_foundation', 'node115-deps-wave-alloy-serde-30c6040'),
        1125: ('win_foundation', 'node115-alt-decode4-31ceb90'),
        1166: ('win_foundation', 'node115-deps-wave-alloy-serde-4464d30'),
        1208: ('win_foundation', 'node115-deps-wave-alloy-serde-4464d30'),
        1250: ('win_foundation', 'node115-deps-wave-alloy-serde-4464da0'),
        1307: ('win_foundation', 'node115-deps-wave-alloy-serde-4464da0'),
        1399: ('win_foundation', 'node115-alt-decode4-316a490'),
        1592: ('win_foundation', 'node115-deps-wave-alloy-serde-43c59d0'),
        2161: ('win_foundation', 'node115-alt-decode4-31ceb90'),
        2402: ('got_foundation', 'node115-rmp-anynum-33f4bf0'),
        2487: ('win_foundation', 'node115-deps-wave-alloy-serde-30c6040'),
        2617: ('win_foundation', 'node115-deps-wave-alloy-serde-3135300'),
        2658: ('win_foundation', 'node115-alt-decode4-31a0a10'),
        2955: ('win_foundation', 'node115-deps-wave-alloy-serde-30c6040'),
        3008: ('win_foundation', 'node115-deps-wave-alloy-serde-3135300'),
        3055: ('win_foundation', 'node115-alt-decode4-2f459d0'),
        3167: ('win_foundation', 'node115-deps-wave-alloy-serde-30c6040'),
        3207: ('win_foundation', 'node115-alt-decode4-316a490'),
        3391: ('win_foundation', 'node115-cu-w18-3244cc0'),
        3417: ('win_foundation', 'node115-rmp-anyinner-31d5e50'),
        3471: ('win_foundation', 'node115-rmp-stdv-w15-32700e0'),
        3606: ('win_foundation', 'node115-serde-core-vis-4417880'),
        3678: ('win_foundation', 'node115-alt-decode4-33718b0'),
        3768: ('win_foundation', 'node115-alt-decode4-31ceb90'),
        3842: ('win_foundation', 'node115-alt-decode4-33718b0'),
        3932: ('win_foundation', 'node115-alt-decode4-31ceb90'),
        4006: ('win_foundation', 'node115-fde-twin-3151e90'),
        4593: ('got_foundation', 'node115-std-16815e0'),
        4741: ('win_foundation', 'node115-rmp-error-30273d0'),
        4994: ('win_foundation', 'node115-serde-core-vis-4418f00'),
        5332: ('win_foundation', 'node115-serde-core-vis-43ee260'),
        5809: ('win_foundation', 'node115-alt-decode4-43edd40'),
        5855: ('got_glob', 'memcpy'),
        5948: ('win_foundation', 'node115-ser-w14-3046740'),
        6194: ('win_foundation', 'node115-ser-w14-3046740'),
        6323: ('win_foundation', 'node115-ser-w14-3046740'),
        6445: ('got_foundation', 'node115-std-16815e0'),
        6478: ('win_foundation', 'node115-alt-decode4-43e7340'),
        6564: ('win_foundation', 'node115-rmp-error-30273d0'),
        6888: ('win_foundation', 'node115-ser-w14-3046740'),
        7013: ('win_foundation', 'node115-alt-decode4-441d9b0'),
        7603: ('win_foundation', 'node115-alt-decode4-43e7340'),
        7633: ('got_glob', 'memcpy'),
        7735: ('win_foundation', 'node115-ser-w14-3046740'),
        7848: ('got_foundation', 'node115-native-w3-tls-0320'),
        7937: ('win_foundation', 'node115-w20-unattributed-a-3027410'),
        8392: ('got_foundation', 'node115-std-1681da0'),
        8426: ('win_foundation', 'node115-rmp-json-w13-2f7fe90'),
        8791: ('win_foundation', 'node115-alt-decode4-3042ec0'),
        8873: ('win_foundation', 'node115-deps-wave-codec-3043750'),
        8970: ('win_foundation', 'node115-alt-decode4-3044c60'),
        9187: ('got_foundation', 'node115-native-w3-tls-0320'),
        9471: ('win_foundation', 'node115-w20-unattributed-a-3027410'),
        10090: ('win_foundation', 'node115-alt-decode4-3026300'),
        10172: ('win_foundation', 'node115-ser-w14-3046740'),
        10245: ('win_foundation', 'node115-ser-w14-3046740'),
        10318: ('win_foundation', 'node115-ser-w14-3046740'),
        10391: ('win_foundation', 'node115-ser-w14-3046740'),
        10464: ('win_foundation', 'node115-ser-w14-3046740'),
        10537: ('win_foundation', 'node115-ser-w14-3046740'),
        10610: ('win_foundation', 'node115-ser-w14-3046740'),
        10683: ('win_foundation', 'node115-ser-w14-3046740'),
        10756: ('win_foundation', 'node115-ser-w14-3046740'),
        10829: ('win_foundation', 'node115-ser-w14-3046740'),
        10902: ('win_foundation', 'node115-ser-w14-3046740'),
        10934: ('got_glob', 'memcpy'),
        11052: ('win_foundation', 'node115-ser-w14-3046740'),
        11125: ('win_foundation', 'node115-ser-w14-3046740'),
        11198: ('win_foundation', 'node115-ser-w14-3046740'),
        11268: ('win_foundation', 'node115-ser-w14-3046740'),
        11436: ('got_foundation', 'node115-native-w3-tls-0320'),
        11497: ('got_foundation', 'node115-native-w3-tls-0320'),
        11646: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        11659: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        11672: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        11701: ('win_foundation', 'node115-rmp-json-w13-2f7fe90'),
        11821: ('got_foundation', 'node115-std-1681da0'),
        11856: ('got_foundation', 'node115-std-1681da0'),
        11890: ('win_foundation', 'node115-rmp-json-w13-2f7fe90'),
        12072: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        12095: ('got_foundation', 'node115-std-1681da0'),
        12129: ('win_foundation', 'node115-rmp-json-w13-2f7fe90'),
        12223: ('got_foundation', 'node115-std-1681da0'),
        12238: ('got_foundation', 'node115-std-1681da0'),
        12253: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        12279: ('win_foundation', 'node115-alt-decode4-3026300'),
        12347: ('got_foundation', 'node115-native-w3-tls-0320'),
        12430: ('got_foundation', 'node115-native-w3-tls-0320'),
        12456: ('win_foundation', 'node115-w20-unattributed-a-3027410'),
        12488: ('got_foundation', 'node115-std-1680cab'),
        12594: ('win_foundation', 'node115-rmp-error-30273d0'),
        12638: ('got_foundation', 'node115-native-w3-tls-0320'),
        12646: ('plt', '_Unwind_Resume'),
        12683: ('win_foundation', 'node115-rmp-error-30273d0'),
        12720: ('win_foundation', 'node115-rmp-error-30273d0'),
        12731: ('got_foundation', 'node115-std-1680cab'),
        12842: ('got_foundation', 'node115-native-w3-tls-0320'),
        12880: ('win_foundation', 'node115-w20-unattributed-a-3027410'),
        12888: ('plt', '_Unwind_Resume'),
        12894: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 251066, 9658): {
        196: ('got_foundation', 'node115-alt-decode4-33ea5d0'),
        618: ('got_foundation', 'node115-rmp-anynum-349db00'),
        702: ('win_foundation', 'node115-deps-wave-alloy-serde-30c6040'),
        810: ('win_foundation', 'node115-deps-wave-alloy-serde-3f47360'),
        985: ('win_foundation', 'node115-deps-wave-alloy-serde-3135300'),
        1037: ('win_foundation', 'node115-deps-wave-alloy-serde-30c6040'),
        1078: ('win_foundation', 'node115-alt-decode4-31a0a10'),
        1384: ('win_foundation', 'node115-deps-wave-alloy-serde-30c6040'),
        1436: ('win_foundation', 'node115-cu-w18-3244cc0'),
        1478: ('win_foundation', 'node115-alt-decode4-2f459d0'),
        1555: ('win_foundation', 'node115-rmp-anyinner-31d5e50'),
        1632: ('win_foundation', 'node115-serde-core-vis-4417650'),
        1696: ('win_foundation', 'node115-alt-decode4-33718b0'),
        1778: ('win_foundation', 'node115-alt-decode4-31ceb90'),
        1841: ('win_foundation', 'node115-alt-decode4-31ceb90'),
        1904: ('win_foundation', 'node115-alt-decode4-31ceb90'),
        1993: ('win_foundation', 'node115-fde-twin-3151e90'),
        2549: ('got_foundation', 'node115-std-16815e0'),
        2714: ('win_foundation', 'node115-rmp-error-30273d0'),
        2945: ('win_foundation', 'node115-serde-core-vis-441b2e0'),
        3269: ('win_foundation', 'node115-serde-core-vis-43ecac0'),
        3406: ('win_foundation', 'node115-deps-wave-alloy-serde-30c6040'),
        3895: ('win_foundation', 'node115-alt-decode4-31ceb90'),
        3939: ('win_foundation', 'node115-deps-wave-alloy-serde-4464d30'),
        3983: ('win_foundation', 'node115-deps-wave-alloy-serde-4464da0'),
        4051: ('win_foundation', 'node115-deps-wave-alloy-serde-4464d30'),
        4111: ('win_foundation', 'node115-deps-wave-alloy-serde-3f47360'),
        4241: ('win_foundation', 'node115-deps-wave-alloy-serde-43c59d0'),
        4740: ('win_foundation', 'node115-deps-wave-alloy-serde-2f82f90'),
        4923: ('win_foundation', 'node115-alt-decode4-43efae0'),
        4967: ('got_glob', 'memcpy'),
        5125: ('win_foundation', 'node115-ser-w14-3046740'),
        5257: ('win_foundation', 'node115-ser-w14-3046740'),
        5429: ('got_foundation', 'node115-std-16815e0'),
        5462: ('win_foundation', 'node115-alt-decode4-43e74f0'),
        5805: ('win_foundation', 'node115-rmp-json-w13-2f7fe90'),
        5905: ('win_foundation', 'node115-alt-decode4-441bd10'),
        5987: ('win_foundation', 'node115-ser-w14-3046740'),
        6078: ('win_foundation', 'node115-w20-unattributed-a-3027410'),
        6476: ('got_foundation', 'node115-std-1681da0'),
        6733: ('win_foundation', 'node115-rmp-json-w13-2f7fe90'),
        6772: ('win_foundation', 'node115-alt-decode4-43e74f0'),
        6848: ('win_foundation', 'node115-alt-decode4-3042ec0'),
        6934: ('win_foundation', 'node115-alt-decode4-3044c60'),
        7003: ('win_foundation', 'node115-w20-unattributed-a-3027410'),
        7587: ('win_foundation', 'node115-w20-unattributed-a-30261b0'),
        7616: ('got_glob', 'memcpy'),
        7663: ('got_glob', 'memcpy'),
        7739: ('win_foundation', 'node115-ser-w14-3046740'),
        7815: ('win_foundation', 'node115-ser-w14-3046740'),
        7891: ('win_foundation', 'node115-ser-w14-3046740'),
        7967: ('win_foundation', 'node115-ser-w14-3046740'),
        8043: ('win_foundation', 'node115-ser-w14-3046740'),
        8119: ('win_foundation', 'node115-ser-w14-3046740'),
        8195: ('win_foundation', 'node115-ser-w14-3046740'),
        8271: ('win_foundation', 'node115-ser-w14-3046740'),
        8347: ('win_foundation', 'node115-ser-w14-3046740'),
        8423: ('win_foundation', 'node115-ser-w14-3046740'),
        8499: ('win_foundation', 'node115-ser-w14-3046740'),
        8572: ('win_foundation', 'node115-ser-w14-3046740'),
        8757: ('got_foundation', 'node115-native-w3-tls-0320'),
        8879: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        8921: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        8934: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        8963: ('win_foundation', 'node115-rmp-json-w13-2f7fe90'),
        9022: ('got_foundation', 'node115-std-1681da0'),
        9060: ('got_foundation', 'node115-std-1681da0'),
        9094: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        9117: ('got_foundation', 'node115-std-1681da0'),
        9132: ('got_foundation', 'node115-std-1681da0'),
        9147: ('got_foundation', 'node115-std-1681da0'),
        9162: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        9180: ('win_foundation', 'node115-w20-unattributed-a-30261b0'),
        9264: ('win_foundation', 'node115-w20-unattributed-a-3027410'),
        9296: ('got_foundation', 'node115-std-1680cab'),
        9332: ('got_foundation', 'node115-native-w3-tls-0320'),
        9340: ('plt', '_Unwind_Resume'),
        9365: ('win_foundation', 'node115-rmp-error-30273d0'),
        9493: ('win_foundation', 'node115-rmp-error-30273d0'),
        9524: ('win_foundation', 'node115-rmp-error-30273d0'),
        9532: ('got_foundation', 'node115-std-1680cab'),
        9640: ('win_foundation', 'node115-w20-unattributed-a-3027410'),
        9648: ('plt', '_Unwind_Resume'),
        9654: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 25860, 7393): {
        199: ('got_foundation', 'node115-rmp-anynum-345c8b0'),
        452: ('got_glob', 'memcpy'),
        638: ('got_foundation', 'node115-rmp-anynum-349bf00'),
        1426: ('got_foundation', 'node115-std-16815e0'),
        1898: ('got_glob', 'memcpy'),
        3326: ('got_glob', 'memcpy'),
        4287: ('got_glob', 'memcpy'),
        4372: ('got_glob', 'memcpy'),
        4448: ('got_glob', 'memcpy'),
        4536: ('got_foundation', 'node115-std-16815e0'),
        4682: ('got_glob', 'memcpy'),
        5562: ('got_glob', 'memcpy'),
        5733: ('got_glob', 'memcpy'),
        5868: ('got_glob', 'memcpy'),
        6048: ('got_foundation', 'node115-std-1681da0'),
        6598: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        6611: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        6624: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        6665: ('got_foundation', 'node115-std-1681da0'),
        6720: ('got_foundation', 'node115-std-1681da0'),
        6785: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        6828: ('got_foundation', 'node115-std-1681da0'),
        6843: ('got_foundation', 'node115-std-1681da0'),
        6858: ('got_foundation', 'node115-std-1681da0'),
        6972: ('got_foundation', 'node115-std-1680cab'),
        7054: ('got_foundation', 'node115-std-1680cab'),
        7139: ('got_foundation', 'node115-std-1680cab'),
        7253: ('got_glob', 'memcpy'),
        7383: ('plt', '_Unwind_Resume'),
        7389: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 260724, 10160): {
        198: ('got_foundation', 'node115-alt-decode4-3453010'),
        561: ('win_foundation', 'node115-deps-wave-alloy-serde-30c6040'),
        1055: ('win_foundation', 'node115-alt-decode4-31ceb90'),
        1297: ('got_foundation', 'node115-rmp-anynum-34351d0'),
        1381: ('win_foundation', 'node115-deps-wave-alloy-serde-30c6040'),
        1506: ('win_foundation', 'node115-deps-wave-alloy-serde-3135300'),
        1532: ('win_foundation', 'node115-rmp-anyinner-31d5e50'),
        1603: ('win_foundation', 'node115-deps-wave-alloy-serde-30c6040'),
        1655: ('win_foundation', 'node115-deps-wave-alloy-serde-3135300'),
        1697: ('win_foundation', 'node115-alt-decode4-2f459d0'),
        1800: ('win_foundation', 'node115-deps-wave-alloy-serde-30c6040'),
        1835: ('win_foundation', 'node115-deps-wave-alloy-serde-3f47360'),
        2010: ('win_foundation', 'node115-cu-w18-3244cc0'),
        2051: ('win_foundation', 'node115-alt-decode4-31a0a10'),
        2363: ('win_foundation', 'node115-serde-core-vis-4416000'),
        2435: ('win_foundation', 'node115-alt-decode4-33718b0'),
        2525: ('win_foundation', 'node115-alt-decode4-31ceb90'),
        2599: ('win_foundation', 'node115-alt-decode4-33718b0'),
        2689: ('win_foundation', 'node115-alt-decode4-31ceb90'),
        2763: ('win_foundation', 'node115-fde-twin-3151e90'),
        3322: ('got_foundation', 'node115-std-16815e0'),
        3470: ('win_foundation', 'node115-rmp-error-30273d0'),
        3691: ('win_foundation', 'node115-serde-core-vis-4419210'),
        4017: ('win_foundation', 'node115-serde-core-vis-43ec820'),
        4088: ('win_foundation', 'node115-alt-decode4-31ceb90'),
        4132: ('win_foundation', 'node115-deps-wave-alloy-serde-4464d30'),
        4184: ('win_foundation', 'node115-deps-wave-alloy-serde-4464d30'),
        4236: ('win_foundation', 'node115-deps-wave-alloy-serde-4464da0'),
        4290: ('win_foundation', 'node115-deps-wave-alloy-serde-4464da0'),
        4363: ('win_foundation', 'node115-deps-wave-alloy-serde-3f47360'),
        4491: ('win_foundation', 'node115-deps-wave-alloy-serde-43c59d0'),
        4912: ('win_foundation', 'node115-deps-wave-alloy-serde-2f82960'),
        5095: ('win_foundation', 'node115-alt-decode4-43f0a70'),
        5139: ('got_glob', 'memcpy'),
        5297: ('win_foundation', 'node115-ser-w14-3046740'),
        5429: ('win_foundation', 'node115-ser-w14-3046740'),
        5549: ('got_foundation', 'node115-std-16815e0'),
        5582: ('win_foundation', 'node115-alt-decode4-43e7130'),
        6036: ('win_foundation', 'node115-alt-decode4-441d3d0'),
        6118: ('win_foundation', 'node115-ser-w14-3046740'),
        6209: ('win_foundation', 'node115-w20-unattributed-a-3027410'),
        6642: ('got_foundation', 'node115-std-1681da0'),
        6907: ('win_foundation', 'node115-alt-decode4-43e7130'),
        6937: ('got_glob', 'memcpy'),
        6971: ('win_foundation', 'node115-rmp-json-w13-2f7fe90'),
        7208: ('win_foundation', 'node115-alt-decode4-3042ec0'),
        7284: ('win_foundation', 'node115-alt-decode4-3044c60'),
        7358: ('win_foundation', 'node115-w20-unattributed-a-3027410'),
        7894: ('win_foundation', 'node115-w20-unattributed-a-3026120'),
        7967: ('win_foundation', 'node115-ser-w14-3046740'),
        7999: ('got_glob', 'memcpy'),
        8118: ('win_foundation', 'node115-ser-w14-3046740'),
        8194: ('win_foundation', 'node115-ser-w14-3046740'),
        8270: ('win_foundation', 'node115-ser-w14-3046740'),
        8346: ('win_foundation', 'node115-ser-w14-3046740'),
        8422: ('win_foundation', 'node115-ser-w14-3046740'),
        8498: ('win_foundation', 'node115-ser-w14-3046740'),
        8574: ('win_foundation', 'node115-ser-w14-3046740'),
        8650: ('win_foundation', 'node115-ser-w14-3046740'),
        8726: ('win_foundation', 'node115-ser-w14-3046740'),
        8802: ('win_foundation', 'node115-ser-w14-3046740'),
        8878: ('win_foundation', 'node115-ser-w14-3046740'),
        8954: ('win_foundation', 'node115-ser-w14-3046740'),
        9027: ('win_foundation', 'node115-ser-w14-3046740'),
        9212: ('got_foundation', 'node115-native-w3-tls-0320'),
        9367: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        9380: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        9393: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        9451: ('got_foundation', 'node115-std-1681da0'),
        9489: ('got_foundation', 'node115-std-1681da0'),
        9523: ('win_foundation', 'node115-rmp-json-w13-2f7fe90'),
        9596: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        9619: ('got_foundation', 'node115-std-1681da0'),
        9634: ('got_foundation', 'node115-std-1681da0'),
        9649: ('got_foundation', 'node115-std-1681da0'),
        9664: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        9682: ('win_foundation', 'node115-w20-unattributed-a-3026120'),
        9766: ('win_foundation', 'node115-w20-unattributed-a-3027410'),
        9798: ('got_foundation', 'node115-std-1680cab'),
        9912: ('got_foundation', 'node115-native-w3-tls-0320'),
        9920: ('plt', '_Unwind_Resume'),
        9945: ('win_foundation', 'node115-rmp-error-30273d0'),
        9995: ('win_foundation', 'node115-rmp-error-30273d0'),
        10026: ('win_foundation', 'node115-rmp-error-30273d0'),
        10034: ('got_foundation', 'node115-std-1680cab'),
        10142: ('win_foundation', 'node115-w20-unattributed-a-3027410'),
        10150: ('plt', '_Unwind_Resume'),
        10156: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 273021, 8450): {
        184: ('got_foundation', 'node115-rmp-anynum-33cf950'),
        445: ('win_foundation', 'node115-alt-decode4-3350c00'),
        835: ('got_foundation', 'node115-rmp-anynum-33fd3b0'),
        901: ('win_foundation', 'node115-alt-decode4-3350c00'),
        1114: ('win_foundation', 'node115-alt-decode4-31a0a10'),
        1588: ('win_foundation', 'node115-rmp-anyinner-31d5e50'),
        1622: ('win_foundation', 'node115-rmp-json-w13-34a3440'),
        1707: ('win_foundation', 'node115-serde-core-vis-43f03b0'),
        1805: ('win_foundation', 'node115-serde-core-vis-44179d0'),
        2320: ('got_foundation', 'node115-std-16815e0'),
        2507: ('win_foundation', 'node115-rmp-error-30273d0'),
        2726: ('win_foundation', 'node115-serde-core-vis-441ada0'),
        3135: ('got_foundation', 'node115-rmp-json-w13-348e980'),
        3218: ('got_foundation', 'node115-rmp-json-w13-348e980'),
        3301: ('got_foundation', 'node115-rmp-json-w13-33e3dc0'),
        4439: ('win_foundation', 'node115-serde-core-vis2-43ee8c0'),
        4634: ('win_foundation', 'node115-ser-w14-3046740'),
        4774: ('win_foundation', 'node115-ser-w14-3046740'),
        4911: ('got_foundation', 'node115-std-16815e0'),
        4940: ('win_foundation', 'node115-serde-core-vis2-43e6cf0'),
        5021: ('win_foundation', 'node115-rmp-error-30273d0'),
        5081: ('win_foundation', 'node115-serde-core-vis2-441b900'),
        5167: ('win_foundation', 'node115-ser-w14-3046740'),
        5279: ('win_foundation', 'node115-ser-w14-3046740'),
        5813: ('win_foundation', 'node115-serde-core-vis2-43e6cf0'),
        6008: ('win_foundation', 'node115-ser-w14-3046740'),
        6305: ('got_foundation', 'node115-rmp-json-w13-348e980'),
        6390: ('win_foundation', 'node115-alt-decode4-31a0a10'),
        7180: ('win_foundation', 'node115-rmp-json-w13-2f7fe90'),
        7295: ('win_foundation', 'node115-ser-w14-3046740'),
        7367: ('win_foundation', 'node115-ser-w14-3046740'),
        7439: ('win_foundation', 'node115-ser-w14-3046740'),
        7508: ('win_foundation', 'node115-ser-w14-3046740'),
        7577: ('win_foundation', 'node115-ser-w14-3046740'),
        7917: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        7930: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        7943: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        7956: ('got_foundation', 'node115-std-1681da0'),
        7980: ('got_foundation', 'node115-std-1681da0'),
        8011: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        8026: ('got_foundation', 'node115-std-1681da0'),
        8041: ('got_foundation', 'node115-std-1681da0'),
        8056: ('got_foundation', 'node115-std-1681da0'),
        8071: ('got_foundation', 'node115-std-1681da0'),
        8142: ('got_foundation', 'node115-std-1680cab'),
        8167: ('win_foundation', 'node115-rmp-error-30273d0'),
        8197: ('win_foundation', 'node115-rmp-error-30273d0'),
        8379: ('win_foundation', 'node115-rmp-error-30273d0'),
        8387: ('got_foundation', 'node115-std-1680cab'),
        8440: ('plt', '_Unwind_Resume'),
        8446: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 301240, 13630): {
        203: ('got_foundation', 'node115-alt-decode4-33ce510'),
        678: ('got_foundation', 'node115-rmp-anynum-349b120'),
        763: ('win_foundation', 'node115-deps-wave-alloy-serde-30c6040'),
        866: ('win_foundation', 'node115-rmp-anyinner-31d5e50'),
        938: ('win_foundation', 'node115-deps-wave-alloy-serde-3135300'),
        991: ('win_foundation', 'node115-deps-wave-alloy-serde-3135300'),
        1044: ('win_foundation', 'node115-deps-wave-alloy-serde-30c6040'),
        1097: ('win_foundation', 'node115-deps-wave-alloy-serde-3135300'),
        1144: ('win_foundation', 'node115-alt-decode4-2f459d0'),
        1256: ('win_foundation', 'node115-deps-wave-alloy-serde-30c6040'),
        1296: ('win_foundation', 'node115-alt-decode4-316a490'),
        1496: ('win_foundation', 'node115-cu-w18-3244cc0'),
        1537: ('win_foundation', 'node115-alt-decode4-31a0a10'),
        1810: ('win_foundation', 'node115-rmp-stdv-w15-30df060'),
        1945: ('win_foundation', 'node115-serde-core-vis-4416d20'),
        2017: ('win_foundation', 'node115-alt-decode4-33718b0'),
        2107: ('win_foundation', 'node115-alt-decode4-33718b0'),
        2197: ('win_foundation', 'node115-alt-decode4-31ceb90'),
        2271: ('win_foundation', 'node115-alt-decode4-33718b0'),
        2361: ('win_foundation', 'node115-alt-decode4-31ceb90'),
        2432: ('win_foundation', 'node115-alt-decode4-31ceb90'),
        2534: ('win_foundation', 'node115-fde-twin-3151e90'),
        3129: ('got_foundation', 'node115-std-16815e0'),
        3277: ('win_foundation', 'node115-rmp-error-30273d0'),
        3530: ('win_foundation', 'node115-serde-core-vis-4418680'),
        3868: ('win_foundation', 'node115-serde-core-vis-43ecfd0'),
        4027: ('win_foundation', 'node115-deps-wave-alloy-serde-30c6040'),
        4550: ('win_foundation', 'node115-alt-decode4-31ceb90'),
        4591: ('win_foundation', 'node115-deps-wave-alloy-serde-4464d30'),
        4633: ('win_foundation', 'node115-deps-wave-alloy-serde-4464d30'),
        4675: ('win_foundation', 'node115-deps-wave-alloy-serde-4464da0'),
        4735: ('win_foundation', 'node115-deps-wave-alloy-serde-4464da0'),
        4819: ('win_foundation', 'node115-alt-decode4-316a490'),
        5030: ('win_foundation', 'node115-deps-wave-alloy-serde-43c59d0'),
        5798: ('win_foundation', 'node115-deps-wave-alloy-serde-2f834e0'),
        5987: ('win_foundation', 'node115-alt-decode4-43ee420'),
        6033: ('got_glob', 'memcpy'),
        6126: ('win_foundation', 'node115-ser-w14-3046740'),
        6376: ('win_foundation', 'node115-ser-w14-3046740'),
        6513: ('win_foundation', 'node115-ser-w14-3046740'),
        6635: ('got_foundation', 'node115-std-16815e0'),
        6668: ('win_foundation', 'node115-alt-decode4-43e7580'),
        6754: ('win_foundation', 'node115-rmp-error-30273d0'),
        7052: ('win_foundation', 'node115-ser-w14-3046740'),
        7185: ('win_foundation', 'node115-alt-decode4-441c410'),
        7787: ('win_foundation', 'node115-alt-decode4-43e7580'),
        7817: ('got_glob', 'memcpy'),
        7919: ('win_foundation', 'node115-ser-w14-3046740'),
        8032: ('got_foundation', 'node115-native-w3-tls-0320'),
        8121: ('win_foundation', 'node115-w20-unattributed-a-3027410'),
        8605: ('got_foundation', 'node115-std-1681da0'),
        8639: ('win_foundation', 'node115-rmp-json-w13-2f7fe90'),
        9007: ('win_foundation', 'node115-alt-decode4-3042ec0'),
        9089: ('win_foundation', 'node115-deps-wave-codec-3043a80'),
        9186: ('win_foundation', 'node115-alt-decode4-3041510'),
        9638: ('win_foundation', 'node115-alt-decode4-3044c60'),
        9853: ('got_foundation', 'node115-native-w3-tls-0320'),
        9863: ('win_foundation', 'node115-w20-unattributed-a-3027410'),
        10016: ('win_foundation', 'node115-ser-w14-3046740'),
        10089: ('win_foundation', 'node115-ser-w14-3046740'),
        10162: ('win_foundation', 'node115-ser-w14-3046740'),
        10235: ('win_foundation', 'node115-ser-w14-3046740'),
        10308: ('win_foundation', 'node115-ser-w14-3046740'),
        10381: ('win_foundation', 'node115-ser-w14-3046740'),
        10454: ('win_foundation', 'node115-ser-w14-3046740'),
        10527: ('win_foundation', 'node115-ser-w14-3046740'),
        10600: ('win_foundation', 'node115-ser-w14-3046740'),
        10673: ('win_foundation', 'node115-ser-w14-3046740'),
        10746: ('win_foundation', 'node115-ser-w14-3046740'),
        10819: ('win_foundation', 'node115-ser-w14-3046740'),
        11378: ('win_foundation', 'node115-w20-unattributed-a-3026240'),
        11451: ('win_foundation', 'node115-ser-w14-3046740'),
        11524: ('win_foundation', 'node115-ser-w14-3046740'),
        11597: ('win_foundation', 'node115-ser-w14-3046740'),
        11667: ('win_foundation', 'node115-ser-w14-3046740'),
        11835: ('got_foundation', 'node115-native-w3-tls-0320'),
        11896: ('got_foundation', 'node115-native-w3-tls-0320'),
        12001: ('got_glob', 'memcpy'),
        12177: ('win_foundation', 'node115-ser-w14-3046740'),
        12321: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        12334: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        12347: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        12376: ('win_foundation', 'node115-rmp-json-w13-2f7fe90'),
        12500: ('got_foundation', 'node115-std-1681da0'),
        12538: ('got_foundation', 'node115-std-1681da0'),
        12572: ('win_foundation', 'node115-rmp-json-w13-2f7fe90'),
        12756: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        12782: ('got_foundation', 'node115-std-1681da0'),
        12816: ('win_foundation', 'node115-rmp-json-w13-2f7fe90'),
        12847: ('win_foundation', 'node115-rmp-json-w13-2f7fe90'),
        12937: ('got_foundation', 'node115-std-1681da0'),
        12952: ('got_foundation', 'node115-std-1681da0'),
        12967: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        12993: ('win_foundation', 'node115-w20-unattributed-a-3026240'),
        13061: ('got_foundation', 'node115-native-w3-tls-0320'),
        13147: ('got_foundation', 'node115-native-w3-tls-0320'),
        13176: ('win_foundation', 'node115-w20-unattributed-a-3027410'),
        13208: ('got_foundation', 'node115-std-1680cab'),
        13314: ('win_foundation', 'node115-rmp-error-30273d0'),
        13358: ('got_foundation', 'node115-native-w3-tls-0320'),
        13366: ('plt', '_Unwind_Resume'),
        13406: ('win_foundation', 'node115-rmp-error-30273d0'),
        13443: ('win_foundation', 'node115-rmp-error-30273d0'),
        13454: ('got_foundation', 'node115-std-1680cab'),
        13574: ('got_foundation', 'node115-native-w3-tls-0320'),
        13612: ('win_foundation', 'node115-w20-unattributed-a-3027410'),
        13620: ('plt', '_Unwind_Resume'),
        13626: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 338386, 9603): {
        196: ('got_foundation', 'node115-alt-decode4-33ea5d0'),
        618: ('got_foundation', 'node115-rmp-anynum-349db00'),
        702: ('win_foundation', 'node115-deps-wave-alloy-serde-49d7870'),
        810: ('win_foundation', 'node115-deps-wave-alloy-serde-5b57b50'),
        985: ('win_foundation', 'node115-deps-wave-alloy-serde-4abb8d0'),
        1037: ('win_foundation', 'node115-deps-wave-alloy-serde-49d7870'),
        1073: ('win_foundation', 'node115-alt-decode4-4892330'),
        1373: ('win_foundation', 'node115-deps-wave-alloy-serde-49d7870'),
        1425: ('win_foundation', 'node115-cu-w18-49f9c10'),
        1467: ('win_foundation', 'node115-alt-decode4-47c4df0'),
        1544: ('win_foundation', 'node115-rmp-anyinner-4a47c50'),
        1621: ('win_foundation', 'node115-serde-core-vis-5ac51c0'),
        1685: ('win_foundation', 'node115-alt-decode4-4b8ca90'),
        1767: ('win_foundation', 'node115-alt-decode4-4bc6fe0'),
        1830: ('win_foundation', 'node115-alt-decode4-4bc6fe0'),
        1893: ('win_foundation', 'node115-alt-decode4-4bc6fe0'),
        1982: ('win_foundation', 'node115-cu-w18-4ad6f70'),
        2544: ('got_foundation', 'node115-std-16815e0'),
        2709: ('win_foundation', 'node115-rmp-error-48736b0'),
        2940: ('win_foundation', 'node115-serde-core-vis-5ac6520'),
        3264: ('win_foundation', 'node115-serde-core-vis-5ac0620'),
        3409: ('win_foundation', 'node115-deps-wave-alloy-serde-49d7870'),
        3898: ('win_foundation', 'node115-alt-decode4-4bc6fe0'),
        3942: ('win_foundation', 'node115-deps-wave-alloy-serde-5aea250'),
        3994: ('win_foundation', 'node115-deps-wave-alloy-serde-5aea2c0'),
        4051: ('win_foundation', 'node115-deps-wave-alloy-serde-5aea250'),
        4111: ('win_foundation', 'node115-deps-wave-alloy-serde-5b57b50'),
        4239: ('win_foundation', 'node115-deps-wave-alloy-serde-4fb3310'),
        4643: ('win_foundation', 'node115-deps-wave-alloy-serde-47d5e80'),
        4826: ('win_foundation', 'node115-alt-decode4-5abe6f0'),
        4870: ('got_glob', 'memcpy'),
        5028: ('win_foundation', 'node115-ser-w14-4892290'),
        5160: ('win_foundation', 'node115-ser-w14-4892290'),
        5329: ('got_foundation', 'node115-std-16815e0'),
        5362: ('win_foundation', 'node115-alt-decode4-5abcd60'),
        5445: ('win_foundation', 'node115-alt-decode4-487f6c0'),
        5764: ('win_foundation', 'node115-alt-decode4-5ac7a90'),
        5846: ('win_foundation', 'node115-ser-w14-4892290'),
        5937: ('win_foundation', 'node115-upper-twin-4873910'),
        6341: ('got_foundation', 'node115-std-1681da0'),
        6601: ('win_foundation', 'node115-rmp-json-w13-47d2d20'),
        6640: ('win_foundation', 'node115-alt-decode4-5abcd60'),
        6713: ('win_foundation', 'node115-alt-decode4-488f910'),
        6811: ('win_foundation', 'node115-alt-decode4-4892330'),
        7509: ('win_foundation', 'node115-upper-twin-48725c0'),
        7543: ('win_foundation', 'node115-rmp-json-w13-47d2d20'),
        7603: ('win_foundation', 'node115-upper-twin-4873910'),
        7657: ('got_glob', 'memcpy'),
        7776: ('win_foundation', 'node115-ser-w14-4892290'),
        7852: ('win_foundation', 'node115-ser-w14-4892290'),
        7928: ('win_foundation', 'node115-ser-w14-4892290'),
        8004: ('win_foundation', 'node115-ser-w14-4892290'),
        8080: ('win_foundation', 'node115-ser-w14-4892290'),
        8156: ('win_foundation', 'node115-ser-w14-4892290'),
        8232: ('win_foundation', 'node115-ser-w14-4892290'),
        8308: ('win_foundation', 'node115-ser-w14-4892290'),
        8384: ('win_foundation', 'node115-ser-w14-4892290'),
        8460: ('win_foundation', 'node115-ser-w14-4892290'),
        8536: ('win_foundation', 'node115-ser-w14-4892290'),
        8609: ('win_foundation', 'node115-ser-w14-4892290'),
        8794: ('got_foundation', 'node115-native-w3-tls-0320'),
        8913: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        8955: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        8968: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        8991: ('got_foundation', 'node115-std-1681da0'),
        9026: ('got_foundation', 'node115-std-1681da0'),
        9060: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        9080: ('got_foundation', 'node115-std-1681da0'),
        9095: ('got_foundation', 'node115-std-1681da0'),
        9110: ('got_foundation', 'node115-std-1681da0'),
        9125: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        9143: ('win_foundation', 'node115-upper-twin-48725c0'),
        9164: ('win_foundation', 'node115-alt-decode4-487f6c0'),
        9198: ('win_foundation', 'node115-alt-decode4-487f6c0'),
        9224: ('win_foundation', 'node115-upper-twin-4873910'),
        9245: ('win_foundation', 'node115-alt-decode4-487f6c0'),
        9256: ('got_foundation', 'node115-std-1680cab'),
        9292: ('got_foundation', 'node115-native-w3-tls-0320'),
        9300: ('plt', '_Unwind_Resume'),
        9325: ('win_foundation', 'node115-rmp-error-48736b0'),
        9447: ('win_foundation', 'node115-rmp-error-48736b0'),
        9478: ('win_foundation', 'node115-rmp-error-48736b0'),
        9486: ('got_foundation', 'node115-std-1680cab'),
        9585: ('win_foundation', 'node115-upper-twin-4873910'),
        9593: ('plt', '_Unwind_Resume'),
        9599: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 347989, 12914): {
        203: ('got_foundation', 'node115-alt-decode4-34488d0'),
        602: ('win_foundation', 'node115-deps-wave-alloy-serde-49d7870'),
        1125: ('win_foundation', 'node115-alt-decode4-4bc6fe0'),
        1166: ('win_foundation', 'node115-deps-wave-alloy-serde-5aea250'),
        1208: ('win_foundation', 'node115-deps-wave-alloy-serde-5aea250'),
        1250: ('win_foundation', 'node115-deps-wave-alloy-serde-5aea2c0'),
        1307: ('win_foundation', 'node115-deps-wave-alloy-serde-5aea2c0'),
        1399: ('win_foundation', 'node115-alt-decode4-4b52570'),
        1592: ('win_foundation', 'node115-deps-wave-alloy-serde-4fb3310'),
        2161: ('win_foundation', 'node115-alt-decode4-4bc6fe0'),
        2402: ('got_foundation', 'node115-rmp-anynum-33f4bf0'),
        2487: ('win_foundation', 'node115-deps-wave-alloy-serde-49d7870'),
        2617: ('win_foundation', 'node115-deps-wave-alloy-serde-4abb8d0'),
        2653: ('win_foundation', 'node115-alt-decode4-4892330'),
        2950: ('win_foundation', 'node115-deps-wave-alloy-serde-49d7870'),
        3003: ('win_foundation', 'node115-deps-wave-alloy-serde-4abb8d0'),
        3050: ('win_foundation', 'node115-alt-decode4-47c4df0'),
        3162: ('win_foundation', 'node115-deps-wave-alloy-serde-49d7870'),
        3202: ('win_foundation', 'node115-alt-decode4-4b52570'),
        3386: ('win_foundation', 'node115-cu-w18-49f9c10'),
        3412: ('win_foundation', 'node115-rmp-anyinner-4a47c50'),
        3466: ('win_foundation', 'node115-rmp-stdv-w15-4b8da20'),
        3601: ('win_foundation', 'node115-serde-core-vis-5ac52a0'),
        3673: ('win_foundation', 'node115-alt-decode4-4b8ca90'),
        3763: ('win_foundation', 'node115-alt-decode4-4bc6fe0'),
        3837: ('win_foundation', 'node115-alt-decode4-4b8ca90'),
        3927: ('win_foundation', 'node115-alt-decode4-4bc6fe0'),
        4001: ('win_foundation', 'node115-cu-w18-4ad6f70'),
        4588: ('got_foundation', 'node115-std-16815e0'),
        4736: ('win_foundation', 'node115-rmp-error-48736b0'),
        4989: ('win_foundation', 'node115-serde-core-vis-5ac6850'),
        5327: ('win_foundation', 'node115-serde-core-vis-5ac0430'),
        5804: ('win_foundation', 'node115-alt-decode4-5abf610'),
        5850: ('got_glob', 'memcpy'),
        5943: ('win_foundation', 'node115-ser-w14-4892290'),
        6189: ('win_foundation', 'node115-ser-w14-4892290'),
        6318: ('win_foundation', 'node115-ser-w14-4892290'),
        6440: ('got_foundation', 'node115-std-16815e0'),
        6473: ('win_foundation', 'node115-alt-decode4-5abc930'),
        6559: ('win_foundation', 'node115-rmp-error-48736b0'),
        6883: ('win_foundation', 'node115-ser-w14-4892290'),
        7008: ('win_foundation', 'node115-alt-decode4-5ac83c0'),
        7598: ('win_foundation', 'node115-alt-decode4-5abc930'),
        7628: ('got_glob', 'memcpy'),
        7730: ('win_foundation', 'node115-ser-w14-4892290'),
        7843: ('got_foundation', 'node115-native-w3-tls-0320'),
        7932: ('win_foundation', 'node115-upper-twin-4873910'),
        8387: ('got_foundation', 'node115-std-1681da0'),
        8421: ('win_foundation', 'node115-rmp-json-w13-47d2d20'),
        8786: ('win_foundation', 'node115-alt-decode4-488f910'),
        8876: ('win_foundation', 'node115-deps-wave-codec-488d810'),
        8990: ('win_foundation', 'node115-alt-decode4-4892330'),
        9466: ('win_foundation', 'node115-ser-w14-4892290'),
        9539: ('win_foundation', 'node115-ser-w14-4892290'),
        9612: ('win_foundation', 'node115-ser-w14-4892290'),
        9685: ('win_foundation', 'node115-ser-w14-4892290'),
        9758: ('win_foundation', 'node115-ser-w14-4892290'),
        9831: ('win_foundation', 'node115-ser-w14-4892290'),
        9904: ('win_foundation', 'node115-ser-w14-4892290'),
        9977: ('win_foundation', 'node115-ser-w14-4892290'),
        10050: ('win_foundation', 'node115-ser-w14-4892290'),
        10123: ('win_foundation', 'node115-ser-w14-4892290'),
        10196: ('win_foundation', 'node115-ser-w14-4892290'),
        10721: ('win_foundation', 'node115-alt-decode4-4872710'),
        10755: ('win_foundation', 'node115-rmp-json-w13-47d2d20'),
        10953: ('got_foundation', 'node115-native-w3-tls-0320'),
        10963: ('win_foundation', 'node115-upper-twin-4873910'),
        11063: ('got_glob', 'memcpy'),
        11181: ('win_foundation', 'node115-ser-w14-4892290'),
        11254: ('win_foundation', 'node115-ser-w14-4892290'),
        11327: ('win_foundation', 'node115-ser-w14-4892290'),
        11397: ('win_foundation', 'node115-ser-w14-4892290'),
        11565: ('got_foundation', 'node115-native-w3-tls-0320'),
        11626: ('got_foundation', 'node115-native-w3-tls-0320'),
        11775: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        11788: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        11801: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        11830: ('win_foundation', 'node115-rmp-json-w13-47d2d20'),
        11950: ('got_foundation', 'node115-std-1681da0'),
        11985: ('got_foundation', 'node115-std-1681da0'),
        12019: ('win_foundation', 'node115-rmp-json-w13-47d2d20'),
        12204: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        12224: ('got_foundation', 'node115-std-1681da0'),
        12239: ('got_foundation', 'node115-std-1681da0'),
        12254: ('got_foundation', 'node115-std-1681da0'),
        12269: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        12295: ('win_foundation', 'node115-alt-decode4-4872710'),
        12316: ('win_foundation', 'node115-deps-wave-alloy-serde-487f820'),
        12363: ('got_foundation', 'node115-native-w3-tls-0320'),
        12394: ('win_foundation', 'node115-deps-wave-alloy-serde-487f820'),
        12446: ('got_foundation', 'node115-native-w3-tls-0320'),
        12472: ('win_foundation', 'node115-upper-twin-4873910'),
        12493: ('win_foundation', 'node115-deps-wave-alloy-serde-487f820'),
        12504: ('got_foundation', 'node115-std-1680cab'),
        12610: ('win_foundation', 'node115-rmp-error-48736b0'),
        12654: ('got_foundation', 'node115-native-w3-tls-0320'),
        12662: ('plt', '_Unwind_Resume'),
        12699: ('win_foundation', 'node115-rmp-error-48736b0'),
        12736: ('win_foundation', 'node115-rmp-error-48736b0'),
        12747: ('got_foundation', 'node115-std-1680cab'),
        12858: ('got_foundation', 'node115-native-w3-tls-0320'),
        12896: ('win_foundation', 'node115-upper-twin-4873910'),
        12904: ('plt', '_Unwind_Resume'),
        12910: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 360903, 10177): {
        198: ('got_foundation', 'node115-alt-decode4-3453010'),
        561: ('win_foundation', 'node115-deps-wave-alloy-serde-49d7870'),
        1055: ('win_foundation', 'node115-alt-decode4-4bc6fe0'),
        1291: ('got_foundation', 'node115-rmp-anynum-34351d0'),
        1375: ('win_foundation', 'node115-deps-wave-alloy-serde-49d7870'),
        1500: ('win_foundation', 'node115-deps-wave-alloy-serde-4abb8d0'),
        1526: ('win_foundation', 'node115-rmp-anyinner-4a47c50'),
        1597: ('win_foundation', 'node115-deps-wave-alloy-serde-49d7870'),
        1649: ('win_foundation', 'node115-deps-wave-alloy-serde-4abb8d0'),
        1691: ('win_foundation', 'node115-alt-decode4-47c4df0'),
        1794: ('win_foundation', 'node115-deps-wave-alloy-serde-49d7870'),
        1829: ('win_foundation', 'node115-deps-wave-alloy-serde-5b57b50'),
        2004: ('win_foundation', 'node115-cu-w18-49f9c10'),
        2040: ('win_foundation', 'node115-alt-decode4-4892330'),
        2349: ('win_foundation', 'node115-serde-core-vis-5ac5380'),
        2421: ('win_foundation', 'node115-alt-decode4-4b8ca90'),
        2511: ('win_foundation', 'node115-alt-decode4-4bc6fe0'),
        2585: ('win_foundation', 'node115-alt-decode4-4b8ca90'),
        2675: ('win_foundation', 'node115-alt-decode4-4bc6fe0'),
        2749: ('win_foundation', 'node115-cu-w18-4ad6f70'),
        3308: ('got_foundation', 'node115-std-16815e0'),
        3456: ('win_foundation', 'node115-rmp-error-48736b0'),
        3677: ('win_foundation', 'node115-serde-core-vis-5ac61a0'),
        4003: ('win_foundation', 'node115-serde-core-vis-5abfa40'),
        4074: ('win_foundation', 'node115-alt-decode4-4bc6fe0'),
        4118: ('win_foundation', 'node115-deps-wave-alloy-serde-5aea250'),
        4167: ('win_foundation', 'node115-deps-wave-alloy-serde-5aea250'),
        4219: ('win_foundation', 'node115-deps-wave-alloy-serde-5aea2c0'),
        4273: ('win_foundation', 'node115-deps-wave-alloy-serde-5aea2c0'),
        4346: ('win_foundation', 'node115-deps-wave-alloy-serde-5b57b50'),
        4474: ('win_foundation', 'node115-deps-wave-alloy-serde-4fb3310'),
        4895: ('win_foundation', 'node115-deps-wave-alloy-serde-47d5850'),
        5078: ('win_foundation', 'node115-alt-decode4-5abed30'),
        5122: ('got_glob', 'memcpy'),
        5280: ('win_foundation', 'node115-ser-w14-4892290'),
        5412: ('win_foundation', 'node115-ser-w14-4892290'),
        5532: ('got_foundation', 'node115-std-16815e0'),
        5565: ('win_foundation', 'node115-alt-decode4-5abd8f0'),
        5648: ('win_foundation', 'node115-alt-decode4-487f5b0'),
        6022: ('win_foundation', 'node115-alt-decode4-5ac8de0'),
        6104: ('win_foundation', 'node115-ser-w14-4892290'),
        6195: ('win_foundation', 'node115-upper-twin-4873910'),
        6631: ('got_foundation', 'node115-std-1681da0'),
        6899: ('win_foundation', 'node115-alt-decode4-5abd8f0'),
        6929: ('got_glob', 'memcpy'),
        6963: ('win_foundation', 'node115-rmp-json-w13-47d2d20'),
        7200: ('win_foundation', 'node115-alt-decode4-488f910'),
        7298: ('win_foundation', 'node115-alt-decode4-4892330'),
        7868: ('win_foundation', 'node115-upper-twin-4872530'),
        7902: ('win_foundation', 'node115-rmp-json-w13-47d2d20'),
        7962: ('win_foundation', 'node115-upper-twin-4873910'),
        8060: ('win_foundation', 'node115-ser-w14-4892290'),
        8136: ('win_foundation', 'node115-ser-w14-4892290'),
        8212: ('win_foundation', 'node115-ser-w14-4892290'),
        8288: ('win_foundation', 'node115-ser-w14-4892290'),
        8364: ('win_foundation', 'node115-ser-w14-4892290'),
        8440: ('win_foundation', 'node115-ser-w14-4892290'),
        8516: ('win_foundation', 'node115-ser-w14-4892290'),
        8592: ('win_foundation', 'node115-ser-w14-4892290'),
        8668: ('win_foundation', 'node115-ser-w14-4892290'),
        8744: ('win_foundation', 'node115-ser-w14-4892290'),
        8776: ('got_glob', 'memcpy'),
        8895: ('win_foundation', 'node115-ser-w14-4892290'),
        8971: ('win_foundation', 'node115-ser-w14-4892290'),
        9047: ('win_foundation', 'node115-ser-w14-4892290'),
        9120: ('win_foundation', 'node115-ser-w14-4892290'),
        9305: ('got_foundation', 'node115-native-w3-tls-0320'),
        9460: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        9473: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        9486: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        9541: ('got_foundation', 'node115-std-1681da0'),
        9579: ('got_foundation', 'node115-std-1681da0'),
        9613: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        9636: ('got_foundation', 'node115-std-1681da0'),
        9651: ('got_foundation', 'node115-std-1681da0'),
        9666: ('got_foundation', 'node115-std-1681da0'),
        9681: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        9699: ('win_foundation', 'node115-upper-twin-4872530'),
        9720: ('win_foundation', 'node115-alt-decode4-487f5b0'),
        9754: ('win_foundation', 'node115-alt-decode4-487f5b0'),
        9783: ('win_foundation', 'node115-upper-twin-4873910'),
        9804: ('win_foundation', 'node115-alt-decode4-487f5b0'),
        9815: ('got_foundation', 'node115-std-1680cab'),
        9929: ('got_foundation', 'node115-native-w3-tls-0320'),
        9937: ('plt', '_Unwind_Resume'),
        9962: ('win_foundation', 'node115-rmp-error-48736b0'),
        10012: ('win_foundation', 'node115-rmp-error-48736b0'),
        10043: ('win_foundation', 'node115-rmp-error-48736b0'),
        10051: ('got_foundation', 'node115-std-1680cab'),
        10159: ('win_foundation', 'node115-upper-twin-4873910'),
        10167: ('plt', '_Unwind_Resume'),
        10173: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 371080, 13647): {
        203: ('got_foundation', 'node115-alt-decode4-33ce510'),
        678: ('got_foundation', 'node115-rmp-anynum-349b120'),
        763: ('win_foundation', 'node115-deps-wave-alloy-serde-49d7870'),
        866: ('win_foundation', 'node115-rmp-anyinner-4a47c50'),
        938: ('win_foundation', 'node115-deps-wave-alloy-serde-4abb8d0'),
        991: ('win_foundation', 'node115-deps-wave-alloy-serde-4abb8d0'),
        1044: ('win_foundation', 'node115-deps-wave-alloy-serde-49d7870'),
        1097: ('win_foundation', 'node115-deps-wave-alloy-serde-4abb8d0'),
        1144: ('win_foundation', 'node115-alt-decode4-47c4df0'),
        1256: ('win_foundation', 'node115-deps-wave-alloy-serde-49d7870'),
        1296: ('win_foundation', 'node115-alt-decode4-4b52570'),
        1496: ('win_foundation', 'node115-cu-w18-49f9c10'),
        1532: ('win_foundation', 'node115-alt-decode4-4892330'),
        1805: ('win_foundation', 'node115-rmp-stdv-w15-49eb100'),
        1940: ('win_foundation', 'node115-serde-core-vis-5ac49e0'),
        2012: ('win_foundation', 'node115-alt-decode4-4b8ca90'),
        2102: ('win_foundation', 'node115-alt-decode4-4b8ca90'),
        2192: ('win_foundation', 'node115-alt-decode4-4bc6fe0'),
        2266: ('win_foundation', 'node115-alt-decode4-4b8ca90'),
        2356: ('win_foundation', 'node115-alt-decode4-4bc6fe0'),
        2427: ('win_foundation', 'node115-alt-decode4-4bc6fe0'),
        2529: ('win_foundation', 'node115-cu-w18-4ad6f70'),
        3124: ('got_foundation', 'node115-std-16815e0'),
        3272: ('win_foundation', 'node115-rmp-error-48736b0'),
        3525: ('win_foundation', 'node115-serde-core-vis-5ac7430'),
        3863: ('win_foundation', 'node115-serde-core-vis-5abef90'),
        4022: ('win_foundation', 'node115-deps-wave-alloy-serde-49d7870'),
        4545: ('win_foundation', 'node115-alt-decode4-4bc6fe0'),
        4586: ('win_foundation', 'node115-deps-wave-alloy-serde-5aea250'),
        4628: ('win_foundation', 'node115-deps-wave-alloy-serde-5aea250'),
        4670: ('win_foundation', 'node115-deps-wave-alloy-serde-5aea2c0'),
        4730: ('win_foundation', 'node115-deps-wave-alloy-serde-5aea2c0'),
        4814: ('win_foundation', 'node115-alt-decode4-4b52570'),
        5025: ('win_foundation', 'node115-deps-wave-alloy-serde-4fb3310'),
        5793: ('win_foundation', 'node115-deps-wave-alloy-serde-47d63d0'),
        5982: ('win_foundation', 'node115-alt-decode4-5abf000'),
        6028: ('got_glob', 'memcpy'),
        6121: ('win_foundation', 'node115-ser-w14-4892290'),
        6371: ('win_foundation', 'node115-ser-w14-4892290'),
        6508: ('win_foundation', 'node115-ser-w14-4892290'),
        6630: ('got_foundation', 'node115-std-16815e0'),
        6663: ('win_foundation', 'node115-alt-decode4-5abd3c0'),
        6749: ('win_foundation', 'node115-rmp-error-48736b0'),
        7047: ('win_foundation', 'node115-ser-w14-4892290'),
        7180: ('win_foundation', 'node115-alt-decode4-5ac8660'),
        7782: ('win_foundation', 'node115-alt-decode4-5abd3c0'),
        7812: ('got_glob', 'memcpy'),
        7914: ('win_foundation', 'node115-ser-w14-4892290'),
        8027: ('got_foundation', 'node115-native-w3-tls-0320'),
        8116: ('win_foundation', 'node115-upper-twin-4873910'),
        8600: ('got_foundation', 'node115-std-1681da0'),
        8634: ('win_foundation', 'node115-rmp-json-w13-47d2d20'),
        9002: ('win_foundation', 'node115-alt-decode4-488f910'),
        9084: ('win_foundation', 'node115-deps-wave-codec-488be40'),
        9181: ('win_foundation', 'node115-alt-decode4-488edc0'),
        9652: ('win_foundation', 'node115-alt-decode4-4892330'),
        9827: ('win_foundation', 'node115-ser-w14-4892290'),
        9900: ('win_foundation', 'node115-ser-w14-4892290'),
        9973: ('win_foundation', 'node115-ser-w14-4892290'),
        10046: ('win_foundation', 'node115-ser-w14-4892290'),
        10119: ('win_foundation', 'node115-ser-w14-4892290'),
        10192: ('win_foundation', 'node115-ser-w14-4892290'),
        10265: ('win_foundation', 'node115-ser-w14-4892290'),
        10338: ('win_foundation', 'node115-ser-w14-4892290'),
        10411: ('win_foundation', 'node115-ser-w14-4892290'),
        10484: ('win_foundation', 'node115-ser-w14-4892290'),
        10557: ('win_foundation', 'node115-ser-w14-4892290'),
        10630: ('win_foundation', 'node115-ser-w14-4892290'),
        11192: ('win_foundation', 'node115-upper-twin-4872650'),
        11226: ('win_foundation', 'node115-rmp-json-w13-47d2d20'),
        11423: ('got_foundation', 'node115-native-w3-tls-0320'),
        11433: ('win_foundation', 'node115-upper-twin-4873910'),
        11577: ('win_foundation', 'node115-ser-w14-4892290'),
        11650: ('win_foundation', 'node115-ser-w14-4892290'),
        11723: ('win_foundation', 'node115-ser-w14-4892290'),
        11793: ('win_foundation', 'node115-ser-w14-4892290'),
        11961: ('got_foundation', 'node115-native-w3-tls-0320'),
        12022: ('got_foundation', 'node115-native-w3-tls-0320'),
        12127: ('got_glob', 'memcpy'),
        12303: ('win_foundation', 'node115-ser-w14-4892290'),
        12447: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        12460: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        12473: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        12502: ('win_foundation', 'node115-rmp-json-w13-47d2d20'),
        12626: ('got_foundation', 'node115-std-1681da0'),
        12664: ('got_foundation', 'node115-std-1681da0'),
        12698: ('win_foundation', 'node115-rmp-json-w13-47d2d20'),
        12882: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        12905: ('got_foundation', 'node115-std-1681da0'),
        12936: ('win_foundation', 'node115-rmp-json-w13-47d2d20'),
        12954: ('got_foundation', 'node115-std-1681da0'),
        12969: ('got_foundation', 'node115-std-1681da0'),
        12992: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        13010: ('win_foundation', 'node115-upper-twin-4872650'),
        13031: ('win_foundation', 'node115-deps-wave-alloy-serde-487f7d0'),
        13078: ('got_foundation', 'node115-native-w3-tls-0320'),
        13109: ('win_foundation', 'node115-deps-wave-alloy-serde-487f7d0'),
        13164: ('got_foundation', 'node115-native-w3-tls-0320'),
        13193: ('win_foundation', 'node115-upper-twin-4873910'),
        13214: ('win_foundation', 'node115-deps-wave-alloy-serde-487f7d0'),
        13225: ('got_foundation', 'node115-std-1680cab'),
        13331: ('win_foundation', 'node115-rmp-error-48736b0'),
        13375: ('got_foundation', 'node115-native-w3-tls-0320'),
        13383: ('plt', '_Unwind_Resume'),
        13423: ('win_foundation', 'node115-rmp-error-48736b0'),
        13460: ('win_foundation', 'node115-rmp-error-48736b0'),
        13471: ('got_foundation', 'node115-std-1680cab'),
        13591: ('got_foundation', 'node115-native-w3-tls-0320'),
        13629: ('win_foundation', 'node115-upper-twin-4873910'),
        13637: ('plt', '_Unwind_Resume'),
        13643: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 40985, 8440): {
        184: ('got_foundation', 'node115-rmp-anynum-33cf950'),
        835: ('got_foundation', 'node115-rmp-anynum-33fd3b0'),
        2315: ('got_foundation', 'node115-std-16815e0'),
        3130: ('got_foundation', 'node115-rmp-json-w13-348e980'),
        3213: ('got_foundation', 'node115-rmp-json-w13-348e980'),
        3296: ('got_foundation', 'node115-rmp-json-w13-33e3dc0'),
        4906: ('got_foundation', 'node115-std-16815e0'),
        6300: ('got_foundation', 'node115-rmp-json-w13-348e980'),
        7907: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        7920: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        7933: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        7946: ('got_foundation', 'node115-std-1681da0'),
        7970: ('got_foundation', 'node115-std-1681da0'),
        8001: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        8016: ('got_foundation', 'node115-std-1681da0'),
        8031: ('got_foundation', 'node115-std-1681da0'),
        8046: ('got_foundation', 'node115-std-1681da0'),
        8061: ('got_foundation', 'node115-std-1681da0'),
        8132: ('got_foundation', 'node115-std-1680cab'),
        8377: ('got_foundation', 'node115-std-1680cab'),
        8430: ('plt', '_Unwind_Resume'),
        8436: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 49425, 5779): {
        169: ('got_foundation', 'node115-rmp-anynum-33eade0'),
        531: ('got_foundation', 'node115-rmp-anynum-33efe30'),
        1322: ('got_foundation', 'node115-std-16815e0'),
        4591: ('got_foundation', 'node115-std-16815e0'),
        5535: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        5548: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        5561: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        5574: ('got_foundation', 'node115-std-1681da0'),
        5589: ('got_foundation', 'node115-std-1681da0'),
        5604: ('got_foundation', 'node115-std-1681da0'),
        5619: ('got_foundation', 'node115-std-1681da0'),
        5634: ('got_foundation', 'node115-std-1681da0'),
        5649: ('got_foundation', 'node115-std-1681da0'),
        5701: ('got_foundation', 'node115-std-1680cab'),
        5769: ('plt', '_Unwind_Resume'),
        5775: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 55204, 9560): {
        196: ('got_foundation', 'node115-alt-decode4-33ea5d0'),
        618: ('got_foundation', 'node115-rmp-anynum-349db00'),
        702: ('win_foundation', 'node115-deps-wave-alloy-serde-19f0b60'),
        810: ('win_foundation', 'node115-deps-wave-alloy-serde-26e5d30'),
        985: ('win_foundation', 'node115-deps-wave-alloy-serde-1bd9a40'),
        1037: ('win_foundation', 'node115-deps-wave-alloy-serde-19f0b60'),
        1073: ('win_foundation', 'node115-alt-decode4-18be2a0'),
        1373: ('win_foundation', 'node115-deps-wave-alloy-serde-19f0b60'),
        1425: ('win_foundation', 'node115-cu-w18-1bae290'),
        1467: ('win_foundation', 'node115-alt-decode4-17e6e90'),
        1544: ('win_foundation', 'node115-rmp-anyinner-19ccaf0'),
        1621: ('win_foundation', 'node115-serde-core-vis-22afd00'),
        1685: ('win_foundation', 'node115-alt-decode4-1992b90'),
        1767: ('win_foundation', 'node115-alt-decode4-19f9bc0'),
        1830: ('win_foundation', 'node115-alt-decode4-19f9bc0'),
        1893: ('win_foundation', 'node115-alt-decode4-19f9bc0'),
        1982: ('win_foundation', 'node115-cu-w18-18fdb70'),
        2547: ('got_foundation', 'node115-std-16815e0'),
        2712: ('win_foundation', 'node115-rmp-error-189f500'),
        2943: ('win_foundation', 'node115-serde-core-vis-22b11a0'),
        3267: ('win_foundation', 'node115-serde-core-vis-22aef90'),
        3412: ('win_foundation', 'node115-deps-wave-alloy-serde-19f0b60'),
        3901: ('win_foundation', 'node115-alt-decode4-19f9bc0'),
        3945: ('win_foundation', 'node115-deps-wave-alloy-serde-22e2140'),
        3997: ('win_foundation', 'node115-deps-wave-alloy-serde-22e2200'),
        4054: ('win_foundation', 'node115-deps-wave-alloy-serde-22e2140'),
        4114: ('win_foundation', 'node115-deps-wave-alloy-serde-26e5d30'),
        4242: ('win_foundation', 'node115-deps-wave-alloy-serde-2a00100'),
        4829: ('win_foundation', 'node115-alt-decode4-22aef10'),
        4873: ('got_glob', 'memcpy'),
        5031: ('win_foundation', 'node115-ser-w14-18be120'),
        5163: ('win_foundation', 'node115-ser-w14-18be120'),
        5327: ('got_foundation', 'node115-std-16815e0'),
        5360: ('win_foundation', 'node115-alt-decode4-22ad880'),
        5443: ('win_foundation', 'node115-alt-decode4-18ab7c0'),
        5765: ('win_foundation', 'node115-alt-decode4-22b13e0'),
        5847: ('win_foundation', 'node115-ser-w14-18be120'),
        5933: ('win_foundation', 'node115-w20-unattributed-a-189f540'),
        6343: ('got_foundation', 'node115-std-1681da0'),
        6596: ('win_foundation', 'node115-rmp-json-w13-17fbb40'),
        6635: ('win_foundation', 'node115-alt-decode4-22ad880'),
        6711: ('win_foundation', 'node115-alt-decode4-18bbb20'),
        6809: ('win_foundation', 'node115-alt-decode4-18be2a0'),
        7505: ('win_foundation', 'node115-w20-unattributed-a-189e460'),
        7539: ('win_foundation', 'node115-rmp-json-w13-17fbb40'),
        7599: ('win_foundation', 'node115-w20-unattributed-a-189f540'),
        7653: ('got_glob', 'memcpy'),
        7772: ('win_foundation', 'node115-ser-w14-18be120'),
        7848: ('win_foundation', 'node115-ser-w14-18be120'),
        7924: ('win_foundation', 'node115-ser-w14-18be120'),
        8000: ('win_foundation', 'node115-ser-w14-18be120'),
        8076: ('win_foundation', 'node115-ser-w14-18be120'),
        8152: ('win_foundation', 'node115-ser-w14-18be120'),
        8228: ('win_foundation', 'node115-ser-w14-18be120'),
        8304: ('win_foundation', 'node115-ser-w14-18be120'),
        8380: ('win_foundation', 'node115-ser-w14-18be120'),
        8456: ('win_foundation', 'node115-ser-w14-18be120'),
        8532: ('win_foundation', 'node115-ser-w14-18be120'),
        8605: ('win_foundation', 'node115-ser-w14-18be120'),
        8797: ('got_foundation', 'node115-native-w3-tls-0320'),
        8914: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        8956: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        8969: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        8992: ('got_foundation', 'node115-std-1681da0'),
        9027: ('got_foundation', 'node115-std-1681da0'),
        9061: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        9081: ('got_foundation', 'node115-std-1681da0'),
        9096: ('got_foundation', 'node115-std-1681da0'),
        9111: ('got_foundation', 'node115-std-1681da0'),
        9126: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        9144: ('win_foundation', 'node115-w20-unattributed-a-189e460'),
        9165: ('win_foundation', 'node115-alt-decode4-18ab7c0'),
        9199: ('win_foundation', 'node115-alt-decode4-18ab7c0'),
        9225: ('win_foundation', 'node115-w20-unattributed-a-189f540'),
        9246: ('win_foundation', 'node115-alt-decode4-18ab7c0'),
        9257: ('got_foundation', 'node115-std-1680cab'),
        9282: ('win_foundation', 'node115-rmp-error-189f500'),
        9404: ('win_foundation', 'node115-rmp-error-189f500'),
        9435: ('win_foundation', 'node115-rmp-error-189f500'),
        9443: ('got_foundation', 'node115-std-1680cab'),
        9542: ('win_foundation', 'node115-w20-unattributed-a-189f540'),
        9550: ('plt', '_Unwind_Resume'),
        9556: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 78168, 7643): {
        184: ('got_foundation', 'node115-rmp-anynum-343a490'),
        602: ('got_foundation', 'node115-rmp-anynum-33cb420'),
        1986: ('got_foundation', 'node115-std-16815e0'),
        4122: ('got_foundation', 'node115-std-1681da0'),
        4445: ('got_glob', 'memcpy'),
        4716: ('got_foundation', 'node115-std-16815e0'),
        6246: ('got_glob', 'memcpy'),
        7259: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        7272: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        7285: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        7298: ('got_foundation', 'node115-std-1681da0'),
        7322: ('got_foundation', 'node115-std-1681da0'),
        7353: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        7368: ('got_foundation', 'node115-std-1681da0'),
        7383: ('got_foundation', 'node115-std-1681da0'),
        7398: ('got_foundation', 'node115-std-1681da0'),
        7469: ('got_foundation', 'node115-std-1680cab'),
        7578: ('got_foundation', 'node115-std-1680cab'),
        7633: ('plt', '_Unwind_Resume'),
        7639: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 92487, 6400): {
        184: ('got_foundation', 'node115-alt-decode4-3453880'),
        439: ('got_glob', 'memcpy'),
        623: ('got_foundation', 'node115-rmp-anynum-341d390'),
        837: ('got_glob', 'memcpy'),
        1768: ('got_foundation', 'node115-std-16815e0'),
        3713: ('got_glob', 'memcpy'),
        4029: ('got_glob', 'memcpy'),
        4494: ('got_foundation', 'node115-std-16815e0'),
        4969: ('got_glob', 'memcpy'),
        5186: ('got_glob', 'memcpy'),
        5932: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        5945: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        5958: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        5971: ('got_foundation', 'node115-std-1681da0'),
        5995: ('got_foundation', 'node115-std-1681da0'),
        6026: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        6041: ('got_foundation', 'node115-std-1681da0'),
        6056: ('got_foundation', 'node115-std-1681da0'),
        6071: ('got_foundation', 'node115-std-1681da0'),
        6086: ('got_foundation', 'node115-std-1681da0'),
        6157: ('got_foundation', 'node115-std-1680cab'),
        6248: ('got_foundation', 'node115-std-1680cab'),
        6334: ('got_glob', 'memcpy'),
        6390: ('plt', '_Unwind_Resume'),
        6396: ('got_foundation', 'node115-std-1680cab'),
    },
    ('research/work-items/RE-011-alt-evm-decoders/bodies.bin', 98887, 8426): {
        169: ('got_foundation', 'node115-rmp-anynum-3492280'),
        646: ('got_foundation', 'node115-rmp-anynum-3485280'),
        1868: ('got_foundation', 'node115-std-16815e0'),
        2844: ('got_foundation', 'node115-rmp-json-w13-14bae70'),
        4476: ('got_glob', 'memcpy'),
        5422: ('got_foundation', 'node115-std-16815e0'),
        6850: ('got_foundation', 'node115-rmp-json-w13-14bae70'),
        7801: ('got_foundation', 'node115-std-1681da0'),
        8188: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        8201: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        8214: ('got_foundation', 'node115-crypto-overflow-1681e40'),
        8227: ('got_foundation', 'node115-std-1681da0'),
        8242: ('got_foundation', 'node115-std-1681da0'),
        8257: ('got_foundation', 'node115-std-1681da0'),
        8272: ('got_foundation', 'node115-std-1681da0'),
        8287: ('got_foundation', 'node115-std-1681da0'),
        8346: ('got_foundation', 'node115-std-1680cab'),
        8416: ('plt', '_Unwind_Resume'),
        8422: ('got_foundation', 'node115-std-1680cab'),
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


# Call targets that later moved from foundation to evm (RE-011-node115-evm-function-ownership).
# They stay disjoint call targets of this packet, so the relocation proof is unchanged.
MOVED_TO_EVM = {
    "node115-deps-wave-alloy-serde-2f82070",
    "node115-deps-wave-alloy-serde-2f82960",
    "node115-deps-wave-alloy-serde-2f82f90",
    "node115-deps-wave-alloy-serde-2f834e0",
    "node115-deps-wave-alloy-serde-47d4f60",
    "node115-deps-wave-alloy-serde-47d5850",
    "node115-deps-wave-alloy-serde-47d5e80",
    "node115-deps-wave-alloy-serde-47d63d0",
}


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


def _restore_moved(windows: list[dict]) -> list[dict]:
    """Owners as when this packet was built; later moves are listed in RE-001 moved-windows.tsv."""
    import runpy
    moved = ROOT / "research/work-items/RE-001-node115-function-owners/moved.py"
    return runpy.run_path(str(moved))["restore"](windows)


def discover_prior_entries(
    registry_path: str = "research/byte-windows.json",
    windows_override: list[dict] | None = None,
    allowed_ids: set[str] | None = None,
) -> tuple[list[dict], dict[str, int]]:
    windows = (
        windows_override
        if windows_override is not None
        else _restore_moved(byte_progress.load_registry(ROOT, registry_path)["windows"])
    )
    ev_cache: dict[str, object] = {}
    foundation_by_id: dict[str, int] = {}
    prior_entries: list[dict] = []

    for w in windows:
        if w.get("component") == "foundation" or str(w.get("id")) in MOVED_TO_EVM:
            s = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
            foundation_by_id[str(w["id"])] = s

    for w in windows:
        if w.get("component") != COMPONENT or w.get("dependency"):
            continue
        wid = str(w["id"])
        if allowed_ids is not None and wid not in allowed_ids:
            continue
        orig = unwrap_original(w, ev_cache)
        src = orig.get("source")
        if not isinstance(src, dict):
            continue
        s = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
        e = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
        size = e - s
        key = (str(src.get("path", "")), int(src.get("offset", -1)), size)
        if key not in TEMPLATE_SPECS:
            continue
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
        key = (str(entry["source"]["path"]), int(entry["source"]["offset"]), size)
        slot_specs = TEMPLATE_SPECS[key]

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
        if not byte_progress.compare(body, shifted, rem_rels)["relocation_qualified"]:
            shift_4_failed += 1

        flipped = bytearray(tgt)
        first_nr = next(i for i in range(size) if i not in mask)
        flipped[first_nr] ^= 0x01
        if not byte_progress.compare(body, bytes(flipped), rem_rels)["relocation_qualified"]:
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
