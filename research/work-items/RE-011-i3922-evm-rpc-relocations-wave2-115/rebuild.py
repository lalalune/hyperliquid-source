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
        221: ('got_foundation', 'node115-std-1680500'),
        280: ('got_foundation', 'node115-std-1680500'),
        321: ('got_foundation', 'node115-std-1680c30'),
        362: ('win_foundation', 'node115-coll-w12-16e0cd0'),
        387: ('got_glob', 'memcpy'),
        464: ('got_foundation', 'node115-std-1688a20'),
        492: ('got_foundation', 'node115-thinlto-141e3a0'),
        597: ('got_foundation', 'node115-std-5c87d50'),
        641: ('got_foundation', 'node115-native-w3-tls-0320'),
        649: ('plt', '_Unwind_Resume'),
    },
    'node115-fp-i3922-evm-rpc-async-2a23350': {
        1046: ('got_glob', 'memcpy'),
        1104: ('got_glob', 'memcpy'),
        1180: ('got_glob', 'memcpy'),
        1222: ('got_foundation', 'node115-std-1681e80'),
        1235: ('got_foundation', 'node115-float-core-1681e60'),
        1253: ('got_foundation', 'node115-std-1681e80'),
        1273: ('got_foundation', 'node115-float-core-1681e60'),
        1340: ('got_foundation', 'node115-std-1680cab'),
        1371: ('plt', '_Unwind_Resume'),
        1408: ('plt', '_Unwind_Resume'),
        1414: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-evm-rpc-async-2a28300': {
        694: ('got_glob', 'memcpy'),
        958: ('got_glob', 'memcpy'),
        1328: ('got_foundation', 'node115-std-1681e80'),
        1341: ('got_foundation', 'node115-float-core-1681e60'),
        1354: ('got_foundation', 'node115-std-1681e80'),
        1369: ('got_foundation', 'node115-float-core-1681e60'),
        1439: ('got_foundation', 'node115-std-1680cab'),
        1491: ('plt', '_Unwind_Resume'),
        1497: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-evm-rpc-async-2a288e0': {
        564: ('got_glob', 'memcpy'),
        794: ('got_foundation', 'node115-std-1681e80'),
        807: ('got_foundation', 'node115-float-core-1681e60'),
        847: ('plt', '_Unwind_Resume'),
        904: ('plt', '_Unwind_Resume'),
        910: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-evm-rpc-async-2a28c80': {
        893: ('got_glob', 'memcpy'),
        1513: ('got_foundation', 'node115-std-1681e80'),
        1526: ('got_foundation', 'node115-float-core-1681e60'),
        1539: ('got_foundation', 'node115-std-1681e80'),
        1554: ('got_foundation', 'node115-float-core-1681e60'),
        1621: ('got_foundation', 'node115-std-1680cab'),
        1670: ('plt', '_Unwind_Resume'),
        1676: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-evm-rpc-async-2a29310': {
        547: ('got_glob', 'memcpy'),
        972: ('got_foundation', 'node115-std-1681e80'),
        985: ('got_foundation', 'node115-float-core-1681e60'),
        1025: ('plt', '_Unwind_Resume'),
        1082: ('plt', '_Unwind_Resume'),
        1088: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-evm-rpc-async-2a29d30': {
        604: ('got_glob', 'memcpy'),
        708: ('got_glob', 'memcpy'),
        769: ('got_glob', 'memcpy'),
        811: ('got_foundation', 'node115-std-1681e80'),
        824: ('got_foundation', 'node115-float-core-1681e60'),
        864: ('plt', '_Unwind_Resume'),
        921: ('plt', '_Unwind_Resume'),
        927: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-evm-rpc-opt-pair32-drop-14a81e0': {
        21: ('win_foundation', 'node115-deps-wave-newtypes-14a9090'),
        40: ('win_foundation', 'node115-deps-wave-newtypes-14a9090'),
        55: ('win_foundation', 'node115-deps-wave-newtypes-14a9090'),
    },
    'node115-fp-i3922-evm-rpc-opt-pair32-drop-1537720': {
        21: ('win_foundation', 'node115-deps-wave-newtypes-1539070'),
        40: ('win_foundation', 'node115-deps-wave-newtypes-1539070'),
        55: ('win_foundation', 'node115-deps-wave-newtypes-1539070'),
    },
    'node115-fp-i3922-evm-rpc-opt-pair32-drop-15895e0': {
        21: ('win_foundation', 'node115-deps-wave-newtypes-158b640'),
        40: ('win_foundation', 'node115-deps-wave-newtypes-158b640'),
        55: ('win_foundation', 'node115-deps-wave-newtypes-158b640'),
    },
    'node115-fp-i3922-evm-rpc-opt-pair32-drop-17040a0': {
        21: ('win_foundation', 'node115-deps-wave-newtypes-1704700'),
        40: ('win_foundation', 'node115-deps-wave-newtypes-1704700'),
        55: ('win_foundation', 'node115-deps-wave-newtypes-1704700'),
    },
    'node115-fp-i3922-evm-rpc-opt-pair32-drop-1718b10': {
        21: ('win_foundation', 'node115-deps-wave-newtypes-171a970'),
        40: ('win_foundation', 'node115-deps-wave-newtypes-171a970'),
        55: ('win_foundation', 'node115-deps-wave-newtypes-171a970'),
    },
    'node115-fp-i3922-evm-rpc-opt-pair32-drop-1883da0': {
        21: ('win_foundation', 'node115-deps-wave-newtypes-18a33d0'),
        40: ('win_foundation', 'node115-deps-wave-newtypes-18a33d0'),
        55: ('win_foundation', 'node115-deps-wave-newtypes-18a33d0'),
    },
    'node115-fp-i3922-evm-rpc-opt-pair32-drop-1d9c750': {
        21: ('win_foundation', 'node115-deps-wave-newtypes-1db14a0'),
        40: ('win_foundation', 'node115-deps-wave-newtypes-1db14a0'),
        55: ('win_foundation', 'node115-deps-wave-newtypes-1db14a0'),
    },
    'node115-fp-i3922-evm-rpc-opt-pair32-drop-22ffec0': {
        21: ('win_foundation', 'node115-deps-wave-newtypes-230ce30'),
        40: ('win_foundation', 'node115-deps-wave-newtypes-230ce30'),
        55: ('win_foundation', 'node115-deps-wave-newtypes-230ce30'),
    },
    'node115-fp-i3922-forward-error-message-174c7b0': {
        90: ('win_foundation', 'node115-coll-w12-16e0cd0'),
        134: ('got_glob', 'memcpy'),
        192: ('got_foundation', 'node115-std-1688a20'),
        218: ('got_foundation', 'node115-thinlto-141e3a0'),
        320: ('got_foundation', 'node115-std-5c87d50'),
        363: ('got_foundation', 'node115-native-w3-tls-0320'),
        371: ('plt', '_Unwind_Resume'),
    },
    'node115-fp-i3922-jsonrpc-result-de-16fdba0': {
        282: ('win_foundation', 'node115-w4-thinlto-vendored-crates-16fd8b0'),
        477: ('win_foundation', 'node115-rmp-json-w13-1742090'),
        878: ('got_foundation', 'node115-rmp-json-w13-5c54bd0'),
        988: ('win_foundation', 'node115-i3929-sq-1704de0'),
    },
    'node115-fp-i3922-jsonrpc-result-de-16fdf90': {
        579: ('win_foundation', 'node115-rmp-json-w13-1742090'),
        1023: ('got_foundation', 'node115-rmp-json-w13-5c54bd0'),
        1141: ('win_foundation', 'node115-rmp-json-w13-1742090'),
        1199: ('win_foundation', 'node115-i3929-sq-1704de0'),
        1253: ('got_foundation', 'node115-native-w3-tls-0320'),
        1336: ('plt', '_Unwind_Resume'),
        1342: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-jsonrpc-result-de-1703d20': {
        65: ('got_foundation', 'node115-native-w3-tls-0320'),
        90: ('got_foundation', 'node115-native-w3-tls-0320'),
        142: ('win_foundation', 'node115-w20-unattributed-a-1704360'),
        165: ('got_foundation', 'node115-native-w3-tls-0320'),
        184: ('got_foundation', 'node115-native-w3-tls-0320'),
        192: ('plt', '_Unwind_Resume'),
    },
    'node115-fp-i3922-jsonrpc-result-de-17044a0': {
        114: ('win_foundation', 'node115-json-io-cleanups-171a0b0'),
        209: ('got_foundation', 'node115-native-w3-tls-0320'),
        217: ('win_foundation', 'node115-fde-twin-171ef00'),
        282: ('got_foundation', 'node115-native-w3-tls-0320'),
        304: ('got_foundation', 'node115-std-1681da0'),
        335: ('win_foundation', 'node115-json-vector-receiver-drop-1703cc0'),
        343: ('got_foundation', 'node115-std-1680cab'),
        366: ('win_foundation', 'node115-json-io-cleanups-171a0b0'),
        399: ('got_foundation', 'node115-native-w3-tls-0320'),
        407: ('plt', '_Unwind_Resume'),
        413: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-jsonrpc-result-de-17048c0': {
        20: ('got_foundation', 'node115-native-w3-tls-0320'),
    },
    'node115-fp-i3922-jsonrpc-result-de-1751380': {
        55: ('win_foundation', 'node115-w2-thinlto-1705d50'),
        217: ('win_foundation', 'node115-ser-w14-17421f0'),
        299: ('win_foundation', 'node115-deps-wave-newtypes-174e8c0'),
        324: ('win_foundation', 'node115-deps-wave-newtypes-174e8c0'),
        332: ('plt', '_Unwind_Resume'),
        338: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-jsonrpc-result-drop-174d1d0': {
        65: ('got_foundation', 'node115-native-w3-tls-0320'),
        90: ('got_foundation', 'node115-native-w3-tls-0320'),
        142: ('win_foundation', 'node115-w20-unattributed-a-174df60'),
        165: ('got_foundation', 'node115-native-w3-tls-0320'),
        184: ('got_foundation', 'node115-native-w3-tls-0320'),
        192: ('plt', '_Unwind_Resume'),
    },
    'node115-fp-i3922-jsonrpc-result-drop-174e3c0': {
        114: ('win_foundation', 'node115-json-io-cleanups-171a0b0'),
        209: ('got_foundation', 'node115-native-w3-tls-0320'),
        217: ('win_foundation', 'node115-fde-twin-171ef00'),
        282: ('got_foundation', 'node115-native-w3-tls-0320'),
        304: ('got_foundation', 'node115-std-1681da0'),
        335: ('win_foundation', 'node115-json-vector-receiver-drop-174d170'),
        343: ('got_foundation', 'node115-std-1680cab'),
        366: ('win_foundation', 'node115-json-io-cleanups-171a0b0'),
        399: ('got_foundation', 'node115-native-w3-tls-0320'),
        407: ('plt', '_Unwind_Resume'),
        413: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-limiter-175ceb0': {
        125: ('got_foundation', 'node115-thinlto-141e3a0'),
        265: ('win_foundation', 'node115-fde-twin-16e4190'),
        336: ('got_foundation', 'node115-native-w3-tls-0315'),
        495: ('win_foundation', 'node115-fde-twin-16e4190'),
        549: ('got_foundation', 'node115-native-w3-tls-0315'),
        829: ('got_foundation', 'node115-std-5c87d50'),
        850: ('got_foundation', 'node115-reserve-failure-141e251'),
        868: ('got_foundation', 'node115-reserve-failure-141e251'),
        916: ('plt', '_Unwind_Resume'),
        922: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-limiter-175d250': {
        133: ('win_foundation', 'node115-fde-twin-16e4190'),
        206: ('got_foundation', 'node115-native-w3-tls-0315'),
        316: ('got_foundation', 'node115-native-w3-tls-0315'),
        520: ('win_foundation', 'node115-fde-twin-16e4190'),
        596: ('got_foundation', 'node115-reserve-failure-141e251'),
        617: ('plt', '_Unwind_Resume'),
        636: ('plt', '_Unwind_Resume'),
        664: ('plt', '_Unwind_Resume'),
        670: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-tx-2a267a0': {
        680: ('got_glob', 'memcpy'),
        944: ('got_glob', 'memcpy'),
        1083: ('got_glob', 'memcpy'),
        1136: ('got_glob', 'memcpy'),
        1218: ('got_glob', 'memcpy'),
        1260: ('got_foundation', 'node115-std-1681e80'),
        1273: ('got_foundation', 'node115-float-core-1681e60'),
        1286: ('got_foundation', 'node115-std-1681e80'),
        1301: ('got_foundation', 'node115-float-core-1681e60'),
        1373: ('got_foundation', 'node115-std-1680cab'),
        1426: ('plt', '_Unwind_Resume'),
        1432: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-i3922-tx-2a29760': {
        697: ('got_glob', 'memcpy'),
        984: ('got_glob', 'memcpy'),
        1124: ('got_glob', 'memcpy'),
        1177: ('got_glob', 'memcpy'),
        1259: ('got_glob', 'memcpy'),
        1301: ('got_foundation', 'node115-std-1681e80'),
        1314: ('got_foundation', 'node115-float-core-1681e60'),
        1327: ('got_foundation', 'node115-std-1681e80'),
        1342: ('got_foundation', 'node115-float-core-1681e60'),
        1412: ('got_foundation', 'node115-std-1680cab'),
        1464: ('plt', '_Unwind_Resume'),
        1470: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-fp-ser3-evm-rpc-175cc70': {
        100: ('win_foundation', 'node115-w20-serde-json-b-173e420'),
        245: ('win_foundation', 'node115-w20-serde-json-b-173e420'),
        369: ('win_foundation', 'node115-rmp-json-w13-175df90'),
        397: ('got_foundation', 'node115-thinlto-5c54800'),
        439: ('win_foundation', 'node115-coll-w12-16e0cd0'),
        476: ('got_foundation', 'node115-std-1680e60'),
        503: ('win_foundation', 'node115-coll-w12-16e0cd0'),
        539: ('win_foundation', 'node115-coll-w12-16e0cd0'),
        561: ('got_foundation', 'node115-std-1681da0'),
    },
    'node115-fp-w9-evm-rpc-2a24880': {
        633: ('got_glob', 'memcpy'),
        694: ('got_glob', 'memcpy'),
        736: ('got_foundation', 'node115-std-1681e80'),
        749: ('got_foundation', 'node115-float-core-1681e60'),
        789: ('plt', '_Unwind_Resume'),
        846: ('plt', '_Unwind_Resume'),
        852: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-i3922-evm-rpc-lock-2a06710': {
        166: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        194: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        206: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        399: ('got_glob', 'bcmp'),
        544: ('win_foundation', 'node115-lock-order-2343b10'),
        677: ('win_foundation', 'node115-std-5c842e0'),
        694: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        778: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600510'),
        826: ('got_foundation', 'node115-std-5c9b900'),
        929: ('got_foundation', 'node115-coll-w12-14caaf0'),
        1073: ('got_foundation', 'node115-native-w3-tls-0315'),
        1106: ('got_glob', 'memcpy'),
        1191: ('win_foundation', 'node115-std-5c842e0'),
        1205: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        1314: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        1339: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        1387: ('got_foundation', 'node115-std-5c9b900'),
        1413: ('got_foundation', 'node115-native-w3-tls-0320'),
        1449: ('got_foundation', 'node115-native-w3-tls-0320'),
        1504: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        1522: ('got_foundation', 'node115-held-identity-1680ba0'),
        1535: ('got_foundation', 'node115-assert-1680b70'),
        1553: ('got_foundation', 'node115-held-identity-1680ba0'),
        1565: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        1579: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        1656: ('got_foundation', 'node115-native-w3-tls-0315'),
        1683: ('got_glob', 'memcpy'),
        1785: ('win_foundation', 'node115-std-5c842e0'),
        1802: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        1901: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        1926: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        1974: ('got_foundation', 'node115-std-5c9b900'),
        2001: ('got_foundation', 'node115-native-w3-tls-0320'),
        2038: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2072: ('got_foundation', 'node115-held-identity-1680ba0'),
        2088: ('got_foundation', 'node115-std-141e264'),
        2104: ('got_foundation', 'node115-std-141e264'),
        2185: ('got_foundation', 'node115-native-w3-tls-0320'),
        2209: ('plt', '_Unwind_Resume'),
        2238: ('got_foundation', 'node115-native-w3-tls-0320'),
        2256: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2264: ('got_foundation', 'node115-std-1680cab'),
        2303: ('got_foundation', 'node115-native-w3-tls-0320'),
        2311: ('plt', '_Unwind_Resume'),
        2327: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2335: ('plt', '_Unwind_Resume'),
        2341: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-i3922-evm-rpc-lock-2a1f3b0': {
        220: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        250: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        259: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        448: ('got_glob', 'bcmp'),
        593: ('win_foundation', 'node115-lock-order-2343b10'),
        724: ('win_foundation', 'node115-std-5c842e0'),
        741: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        825: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600510'),
        873: ('got_foundation', 'node115-std-5c9b900'),
        974: ('got_foundation', 'node115-coll-w12-14caaf0'),
        1115: ('got_foundation', 'node115-native-w3-tls-0315'),
        1148: ('got_glob', 'memcpy'),
        1231: ('win_foundation', 'node115-std-5c842e0'),
        1245: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        1354: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        1379: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        1427: ('got_foundation', 'node115-std-5c9b900'),
        1453: ('got_foundation', 'node115-native-w3-tls-0320'),
        1489: ('got_foundation', 'node115-native-w3-tls-0320'),
        1544: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        1562: ('got_foundation', 'node115-held-identity-1680ba0'),
        1575: ('got_foundation', 'node115-assert-1680b70'),
        1593: ('got_foundation', 'node115-held-identity-1680ba0'),
        1605: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        1619: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        1696: ('got_foundation', 'node115-native-w3-tls-0315'),
        1726: ('got_glob', 'memcpy'),
        1835: ('win_foundation', 'node115-std-5c842e0'),
        1852: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        1951: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        1976: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        2024: ('got_foundation', 'node115-std-5c9b900'),
        2051: ('got_foundation', 'node115-native-w3-tls-0320'),
        2082: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2141: ('got_foundation', 'node115-held-identity-1680ba0'),
        2157: ('got_foundation', 'node115-std-141e264'),
        2173: ('got_foundation', 'node115-std-141e264'),
        2253: ('got_foundation', 'node115-native-w3-tls-0320'),
        2277: ('plt', '_Unwind_Resume'),
        2306: ('got_foundation', 'node115-native-w3-tls-0320'),
        2324: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2332: ('got_foundation', 'node115-std-1680cab'),
        2371: ('got_foundation', 'node115-native-w3-tls-0320'),
        2379: ('plt', '_Unwind_Resume'),
        2395: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2403: ('plt', '_Unwind_Resume'),
        2409: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-i3922-evm-rpc-lock-2a21c70': {
        177: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        202: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        217: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        415: ('got_glob', 'bcmp'),
        560: ('win_foundation', 'node115-lock-order-2343b10'),
        693: ('win_foundation', 'node115-std-5c842e0'),
        710: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        794: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600510'),
        842: ('got_foundation', 'node115-std-5c9b900'),
        945: ('got_foundation', 'node115-coll-w12-14caaf0'),
        1089: ('got_foundation', 'node115-native-w3-tls-0315'),
        1122: ('got_glob', 'memcpy'),
        1207: ('win_foundation', 'node115-std-5c842e0'),
        1221: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        1330: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        1355: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        1403: ('got_foundation', 'node115-std-5c9b900'),
        1429: ('got_foundation', 'node115-native-w3-tls-0320'),
        1465: ('got_foundation', 'node115-native-w3-tls-0320'),
        1519: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        1537: ('got_foundation', 'node115-held-identity-1680ba0'),
        1550: ('got_foundation', 'node115-assert-1680b70'),
        1568: ('got_foundation', 'node115-held-identity-1680ba0'),
        1580: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        1594: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        1670: ('got_foundation', 'node115-native-w3-tls-0315'),
        1697: ('got_glob', 'memcpy'),
        1799: ('win_foundation', 'node115-std-5c842e0'),
        1816: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        1915: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        1940: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        1988: ('got_foundation', 'node115-std-5c9b900'),
        2015: ('got_foundation', 'node115-native-w3-tls-0320'),
        2052: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2108: ('got_foundation', 'node115-held-identity-1680ba0'),
        2124: ('got_foundation', 'node115-std-141e264'),
        2140: ('got_foundation', 'node115-std-141e264'),
        2221: ('got_foundation', 'node115-native-w3-tls-0320'),
        2245: ('plt', '_Unwind_Resume'),
        2274: ('got_foundation', 'node115-native-w3-tls-0320'),
        2292: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2300: ('got_foundation', 'node115-std-1680cab'),
        2339: ('got_foundation', 'node115-native-w3-tls-0320'),
        2347: ('plt', '_Unwind_Resume'),
        2363: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2371: ('plt', '_Unwind_Resume'),
        2377: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-i3922-evm-rpc-lock-2a24be0': {
        206: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        231: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        240: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        415: ('got_glob', 'bcmp'),
        565: ('win_foundation', 'node115-lock-order-2343b10'),
        703: ('win_foundation', 'node115-std-5c842e0'),
        720: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        801: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600510'),
        846: ('got_foundation', 'node115-std-5c9b900'),
        949: ('got_foundation', 'node115-coll-w12-14caaf0'),
        1085: ('got_foundation', 'node115-native-w3-tls-0315'),
        1118: ('got_glob', 'memcpy'),
        1203: ('win_foundation', 'node115-std-5c842e0'),
        1217: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        1317: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        1342: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        1390: ('got_foundation', 'node115-std-5c9b900'),
        1416: ('got_foundation', 'node115-native-w3-tls-0320'),
        1452: ('got_foundation', 'node115-native-w3-tls-0320'),
        1505: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        1523: ('got_foundation', 'node115-held-identity-1680ba0'),
        1536: ('got_foundation', 'node115-assert-1680b70'),
        1554: ('got_foundation', 'node115-held-identity-1680ba0'),
        1566: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        1580: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        1657: ('got_foundation', 'node115-native-w3-tls-0315'),
        1684: ('got_glob', 'memcpy'),
        1775: ('win_foundation', 'node115-std-5c842e0'),
        1792: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        1899: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        1924: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        1972: ('got_foundation', 'node115-std-5c9b900'),
        1999: ('got_foundation', 'node115-native-w3-tls-0320'),
        2024: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2057: ('got_foundation', 'node115-held-identity-1680ba0'),
        2073: ('got_foundation', 'node115-std-141e264'),
        2089: ('got_foundation', 'node115-std-141e264'),
        2170: ('got_foundation', 'node115-native-w3-tls-0320'),
        2194: ('plt', '_Unwind_Resume'),
        2223: ('got_foundation', 'node115-native-w3-tls-0320'),
        2241: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2249: ('got_foundation', 'node115-std-1680cab'),
        2288: ('got_foundation', 'node115-native-w3-tls-0320'),
        2296: ('plt', '_Unwind_Resume'),
        2309: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2317: ('plt', '_Unwind_Resume'),
        2323: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-i3922-evm-rpc-lock-2a25500': {
        212: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        237: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        246: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        447: ('got_glob', 'bcmp'),
        597: ('win_foundation', 'node115-lock-order-2343b10'),
        735: ('win_foundation', 'node115-std-5c842e0'),
        752: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        833: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600510'),
        878: ('got_foundation', 'node115-std-5c9b900'),
        981: ('got_foundation', 'node115-coll-w12-14caaf0'),
        1115: ('got_foundation', 'node115-native-w3-tls-0315'),
        1148: ('got_glob', 'memcpy'),
        1233: ('win_foundation', 'node115-std-5c842e0'),
        1247: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        1347: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        1372: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        1420: ('got_foundation', 'node115-std-5c9b900'),
        1446: ('got_foundation', 'node115-native-w3-tls-0320'),
        1482: ('got_foundation', 'node115-native-w3-tls-0320'),
        1534: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        1552: ('got_foundation', 'node115-held-identity-1680ba0'),
        1565: ('got_foundation', 'node115-assert-1680b70'),
        1583: ('got_foundation', 'node115-held-identity-1680ba0'),
        1595: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        1609: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        1683: ('got_foundation', 'node115-native-w3-tls-0315'),
        1710: ('got_glob', 'memcpy'),
        1802: ('win_foundation', 'node115-std-5c842e0'),
        1819: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        1926: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        1951: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        1999: ('got_foundation', 'node115-std-5c9b900'),
        2026: ('got_foundation', 'node115-native-w3-tls-0320'),
        2052: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2108: ('got_foundation', 'node115-held-identity-1680ba0'),
        2124: ('got_foundation', 'node115-std-141e264'),
        2140: ('got_foundation', 'node115-std-141e264'),
        2221: ('got_foundation', 'node115-native-w3-tls-0320'),
        2245: ('plt', '_Unwind_Resume'),
        2274: ('got_foundation', 'node115-native-w3-tls-0320'),
        2292: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2300: ('got_foundation', 'node115-std-1680cab'),
        2339: ('got_foundation', 'node115-native-w3-tls-0320'),
        2347: ('plt', '_Unwind_Resume'),
        2360: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2368: ('plt', '_Unwind_Resume'),
        2374: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-i3922-evm-rpc-lock-2a25e50': {
        177: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        202: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        217: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        415: ('got_glob', 'bcmp'),
        560: ('win_foundation', 'node115-lock-order-2343b10'),
        693: ('win_foundation', 'node115-std-5c842e0'),
        710: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        794: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600510'),
        842: ('got_foundation', 'node115-std-5c9b900'),
        945: ('got_foundation', 'node115-coll-w12-14caaf0'),
        1089: ('got_foundation', 'node115-native-w3-tls-0315'),
        1122: ('got_glob', 'memcpy'),
        1207: ('win_foundation', 'node115-std-5c842e0'),
        1221: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        1330: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        1355: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        1403: ('got_foundation', 'node115-std-5c9b900'),
        1429: ('got_foundation', 'node115-native-w3-tls-0320'),
        1465: ('got_foundation', 'node115-native-w3-tls-0320'),
        1519: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        1537: ('got_foundation', 'node115-held-identity-1680ba0'),
        1550: ('got_foundation', 'node115-assert-1680b70'),
        1568: ('got_foundation', 'node115-held-identity-1680ba0'),
        1580: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        1594: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        1670: ('got_foundation', 'node115-native-w3-tls-0315'),
        1697: ('got_glob', 'memcpy'),
        1799: ('win_foundation', 'node115-std-5c842e0'),
        1816: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        1915: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        1940: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        1988: ('got_foundation', 'node115-std-5c9b900'),
        2015: ('got_foundation', 'node115-native-w3-tls-0320'),
        2052: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2108: ('got_foundation', 'node115-held-identity-1680ba0'),
        2124: ('got_foundation', 'node115-std-141e264'),
        2140: ('got_foundation', 'node115-std-141e264'),
        2221: ('got_foundation', 'node115-native-w3-tls-0320'),
        2245: ('plt', '_Unwind_Resume'),
        2274: ('got_foundation', 'node115-native-w3-tls-0320'),
        2292: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2300: ('got_foundation', 'node115-std-1680cab'),
        2339: ('got_foundation', 'node115-native-w3-tls-0320'),
        2347: ('plt', '_Unwind_Resume'),
        2363: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2371: ('plt', '_Unwind_Resume'),
        2377: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-i3922-evm-rpc-lock-2a2b890': {
        212: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        242: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        251: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        448: ('got_glob', 'bcmp'),
        593: ('win_foundation', 'node115-lock-order-2343b10'),
        724: ('win_foundation', 'node115-std-5c842e0'),
        741: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        825: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600510'),
        873: ('got_foundation', 'node115-std-5c9b900'),
        974: ('got_foundation', 'node115-coll-w12-14caaf0'),
        1115: ('got_foundation', 'node115-native-w3-tls-0315'),
        1148: ('got_glob', 'memcpy'),
        1231: ('win_foundation', 'node115-std-5c842e0'),
        1245: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        1354: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        1379: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        1427: ('got_foundation', 'node115-std-5c9b900'),
        1453: ('got_foundation', 'node115-native-w3-tls-0320'),
        1489: ('got_foundation', 'node115-native-w3-tls-0320'),
        1544: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        1562: ('got_foundation', 'node115-held-identity-1680ba0'),
        1575: ('got_foundation', 'node115-assert-1680b70'),
        1593: ('got_foundation', 'node115-held-identity-1680ba0'),
        1605: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        1619: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        1696: ('got_foundation', 'node115-native-w3-tls-0315'),
        1726: ('got_glob', 'memcpy'),
        1835: ('win_foundation', 'node115-std-5c842e0'),
        1852: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        1951: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        1976: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        2024: ('got_foundation', 'node115-std-5c9b900'),
        2051: ('got_foundation', 'node115-native-w3-tls-0320'),
        2082: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2141: ('got_foundation', 'node115-held-identity-1680ba0'),
        2157: ('got_foundation', 'node115-std-141e264'),
        2173: ('got_foundation', 'node115-std-141e264'),
        2253: ('got_foundation', 'node115-native-w3-tls-0320'),
        2277: ('plt', '_Unwind_Resume'),
        2306: ('got_foundation', 'node115-native-w3-tls-0320'),
        2324: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2332: ('got_foundation', 'node115-std-1680cab'),
        2371: ('got_foundation', 'node115-native-w3-tls-0320'),
        2379: ('plt', '_Unwind_Resume'),
        2395: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2403: ('plt', '_Unwind_Resume'),
        2409: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-i3922-evm-rpc-lock-2a2c200': {
        212: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        242: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        251: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        448: ('got_glob', 'bcmp'),
        593: ('win_foundation', 'node115-lock-order-2343b10'),
        724: ('win_foundation', 'node115-std-5c842e0'),
        741: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        825: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600510'),
        873: ('got_foundation', 'node115-std-5c9b900'),
        974: ('got_foundation', 'node115-coll-w12-14caaf0'),
        1115: ('got_foundation', 'node115-native-w3-tls-0315'),
        1148: ('got_glob', 'memcpy'),
        1231: ('win_foundation', 'node115-std-5c842e0'),
        1245: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        1354: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        1379: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        1427: ('got_foundation', 'node115-std-5c9b900'),
        1453: ('got_foundation', 'node115-native-w3-tls-0320'),
        1489: ('got_foundation', 'node115-native-w3-tls-0320'),
        1544: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        1562: ('got_foundation', 'node115-held-identity-1680ba0'),
        1575: ('got_foundation', 'node115-assert-1680b70'),
        1593: ('got_foundation', 'node115-held-identity-1680ba0'),
        1605: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        1619: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        1696: ('got_foundation', 'node115-native-w3-tls-0315'),
        1726: ('got_glob', 'memcpy'),
        1835: ('win_foundation', 'node115-std-5c842e0'),
        1852: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        1951: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        1976: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        2024: ('got_foundation', 'node115-std-5c9b900'),
        2051: ('got_foundation', 'node115-native-w3-tls-0320'),
        2082: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2141: ('got_foundation', 'node115-held-identity-1680ba0'),
        2157: ('got_foundation', 'node115-std-141e264'),
        2173: ('got_foundation', 'node115-std-141e264'),
        2253: ('got_foundation', 'node115-native-w3-tls-0320'),
        2277: ('plt', '_Unwind_Resume'),
        2306: ('got_foundation', 'node115-native-w3-tls-0320'),
        2324: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2332: ('got_foundation', 'node115-std-1680cab'),
        2371: ('got_foundation', 'node115-native-w3-tls-0320'),
        2379: ('plt', '_Unwind_Resume'),
        2395: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2403: ('plt', '_Unwind_Resume'),
        2409: ('got_foundation', 'node115-std-1680cab'),
    },
    'node115-i3922-evm-rpc-lock-2a2f0d0': {
        177: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        202: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        217: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        415: ('got_glob', 'bcmp'),
        560: ('win_foundation', 'node115-lock-order-2343b10'),
        693: ('win_foundation', 'node115-std-5c842e0'),
        710: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        794: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600510'),
        842: ('got_foundation', 'node115-std-5c9b900'),
        945: ('got_foundation', 'node115-coll-w12-14caaf0'),
        1089: ('got_foundation', 'node115-native-w3-tls-0315'),
        1122: ('got_glob', 'memcpy'),
        1207: ('win_foundation', 'node115-std-5c842e0'),
        1221: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        1330: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        1355: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        1403: ('got_foundation', 'node115-std-5c9b900'),
        1429: ('got_foundation', 'node115-native-w3-tls-0320'),
        1465: ('got_foundation', 'node115-native-w3-tls-0320'),
        1519: ('got_foundation', 'node115-held-identity-5c9d1c0'),
        1537: ('got_foundation', 'node115-held-identity-1680ba0'),
        1550: ('got_foundation', 'node115-assert-1680b70'),
        1568: ('got_foundation', 'node115-held-identity-1680ba0'),
        1580: ('win_foundation', 'node115-foundation-lock-order-26a05d0'),
        1594: ('got_foundation', 'node115-held-lifecycle-5ca0d20'),
        1670: ('got_foundation', 'node115-native-w3-tls-0315'),
        1697: ('got_glob', 'memcpy'),
        1799: ('win_foundation', 'node115-std-5c842e0'),
        1816: ('got_foundation', 'node115-fp-foundation-occurrences-1563d10'),
        1915: ('win_foundation', 'node115-fp-foundation-lock-release-25fff10'),
        1940: ('win_foundation', 'node115-fp-foundation-lock-acquire-2600290'),
        1988: ('got_foundation', 'node115-std-5c9b900'),
        2015: ('got_foundation', 'node115-native-w3-tls-0320'),
        2052: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2108: ('got_foundation', 'node115-held-identity-1680ba0'),
        2124: ('got_foundation', 'node115-std-141e264'),
        2140: ('got_foundation', 'node115-std-141e264'),
        2221: ('got_foundation', 'node115-native-w3-tls-0320'),
        2245: ('plt', '_Unwind_Resume'),
        2274: ('got_foundation', 'node115-native-w3-tls-0320'),
        2292: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2300: ('got_foundation', 'node115-std-1680cab'),
        2339: ('got_foundation', 'node115-native-w3-tls-0320'),
        2347: ('plt', '_Unwind_Resume'),
        2363: ('win_foundation', 'node115-fp-foundation-lock-release-26e2610'),
        2371: ('plt', '_Unwind_Resume'),
        2377: ('got_foundation', 'node115-std-1680cab'),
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
            json.dumps({"packet_id": PACKET_ID, "target_sha256": EXPECTED_SHA256, "entries": prior_entries}, indent=2)
            + "\n",
            encoding="utf-8",
        )
        PLACED_PATH.write_bytes(placed_bytes)
        COMPARISON_PATH.write_text(json.dumps(comp, indent=2) + "\n", encoding="utf-8")
        write_manifest()
        if args.check:
            verify_all(args.registry)
        print(json.dumps({"mode": "rebuild", "summary": comp["summary"], "negative_controls": neg}, indent=2))
        return

    print(json.dumps({"mode": "check", **verify_all(args.registry)}, indent=2))


if __name__ == "__main__":
    main()
