#!/usr/bin/env python3
"""Bind the hl-node reader of Locus child 2 (scl / SpotClearinghouse) to pinned node #115 bytes.

Static analysis and offline x86-64 interpretation only (Python stdlib plus
repo-local tools/x86_115.py and tools/freeze_snapshot_115.py; no third-party
Python packages required):
- authenticates artifacts/node/115/hl-node (SHA-256), re-runs upstream
  RE-009-node115-locus-context-root-captures/verify.py, and binds captures.tsv
  row 0.2 (scl at Locus +0x80, 0x5f0 B, desc 0x64793d0, visit 0x3bca370,
  create 0x3bca2d0);
- verifies exact .eh_frame half-open [start, end) FDE bounds for all 206
  functions in the scl visit/create/iterator/helper graph, all 148 descriptors
  via R_X86_64_RELATIVE relocations (drop, size, align, visit, create),
  the option tag tuples (0x648e5d8, 0x648e5e8), the clock thunk 0x3d5e950 ->
  0x64df5a0 -> 0x141b1e0, the 5-arm enum jump table 0x7b1ea8 (0x3bcca10),
  and the 7-arm enum jump table 0x7d040c (0x45049c0);
- executes #115 0x3bca2d0 + 0x3bca370 end-to-end in tools/x86_115.py across
  all 14 top-level children, all 14 SpotMeta children, all 21 [0.11] children,
  all 21 maps (wrapped rings AND all 19 unique tree iterators including
  height-1 multi-node B-trees), all 9 indexed tables, all 5 Vecs, all 6 sets
  and VecDeques, all 9 Options (tagged and niche 1<<63), all 4 enums (including
  3-arm niche 0x43d9e90), and all 3 fixed [T; 2] arrays:
    * zero 0x5f0-byte scl fixture (52 leaves, exact BLAKE3 reduction root
      27dec27b80b8333dd8726c83bf607c4b7b470444b4f3271025388556f1019c57);
    * fully populated 14-child ring fixture (236 leaves, exact BLAKE3 reduction root
      187827268e0cfdc5f9b26cae9755a4c8b5257eddf333584d6a4e0aa200755707);
    * fully populated 14-child tree fixture (236 leaves, byte-identical to ring);
    * unread-gap invariance executed natively on #115;
- binds every offset, length, Table geometry, Map slot tuple, deploy table,
  and wiring in src/hl-node/src/checkpoint_root/{locus_scl.rs,locus.rs},
  checkpoint_root.rs, and all 32 bytes of both the pinned zero and populated
  scl BLAKE3 roots in tests/checkpoint_locus_scl.rs;
- rejects 43/43 non-vacuous mutation controls (12 relocation, 14 executed ELF,
  17 Rust source).

With --cargo it also runs the hl-node checkpoint_locus*, checkpoint_hyper_evm,
and checkpoint_root offline-locked tests. The target binary is never executed
natively.
"""

import argparse
import csv
import hashlib
import re
import struct
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

if not __debug__:
    raise SystemExit("assertions required")

ROOT = Path(__file__).resolve().parents[3]
ITEMS = ROOT / "research/work-items"
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as X  # noqa: E402
from freeze_snapshot_115 import read_va  # noqa: E402

TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
CAPTURES_PACKET = ITEMS / "RE-009-node115-locus-context-root-captures"
CAPTURES_TSV = CAPTURES_PACKET / "captures.tsv"
RUST_SCL = ROOT / "src/hl-node/src/checkpoint_root/locus_scl.rs"
RUST_LOCUS = ROOT / "src/hl-node/src/checkpoint_root/locus.rs"
RUST_ROOT = ROOT / "src/hl-node/src/checkpoint_root.rs"
RUST_TEST = ROOT / "src/hl-node/tests/checkpoint_locus_scl.rs"

H = X.HEAP_BASE
UNCREATED = 0x8000000000000001
NICHE_NONE = 1 << 63
ALLOC_SLOT = 0x64DF480
OOM_SLOT = 0x64DF498
FREE_SLOT = 0x64DF4A0
MEMCPY_SLOT = 0x64DF508
GROW_SLOT = 0x64E4D40
CLOCK_SLOT = 0x64DF5A0
DROP_FN = 0x41C70D0
ZERO_SCL_BLAKE3 = "27dec27b80b8333dd8726c83bf607c4b7b470444b4f3271025388556f1019c57"
POP_SCL_BLAKE3 = "187827268e0cfdc5f9b26cae9755a4c8b5257eddf333584d6a4e0aa200755707"

# Exact .eh_frame FDE half-open [start, end) ranges in node #115 (206 functions).
FDE_RANGES = {
    0x14193F0: 0x1419618, 0x1419620: 0x14196CB, 0x14196D0: 0x14198F8,
    0x1419900: 0x14199AC, 0x14199B0: 0x1419A59, 0x1419D40: 0x1419DEB,
    0x141A020: 0x141A248, 0x141A8C0: 0x141A9F7, 0x141B1E0: 0x141B3A3,
    0x141B3B0: 0x141B3B6, 0x141B3C0: 0x141B469, 0x141B600: 0x141B606,
    0x141B610: 0x141B633, 0x141B9A0: 0x141B9A6, 0x141B9B0: 0x141BA72,
    0x141BA80: 0x141BB34, 0x141BDB0: 0x141BEB9, 0x150D540: 0x150D546,
    0x150D550: 0x150D556, 0x150D9D0: 0x150D9D6, 0x150D9E0: 0x150D9E6,
    0x35C3150: 0x35C319D, 0x35C4070: 0x35C40C1, 0x37B9D20: 0x37B9D25,
    0x37BA370: 0x37BA3D5, 0x37BAAB0: 0x37BAB0E, 0x37C3570: 0x37C3748,
    0x37C3750: 0x37C3960, 0x37C3960: 0x37C3B7A, 0x37C3DB0: 0x37C3FD8,
    0x37C4200: 0x37C4428, 0x37C4430: 0x37C4644, 0x37C4880: 0x37C4A94,
    0x37C4C80: 0x37C4EA4, 0x37C50E0: 0x37C52F7, 0x37C67C0: 0x37C69D0,
    0x37C6E10: 0x37C7024, 0x37C89B0: 0x37C8BD8, 0x37C98F0: 0x37C9AF8,
    0x37C9E40: 0x37CA056, 0x37CA8E0: 0x37CAAFB, 0x37CAF60: 0x37CB188,
    0x37CC2E0: 0x37CC504, 0x37CD990: 0x37CDBA6, 0x37CE220: 0x37CE448,
    0x3B83130: 0x3B83136, 0x3B83140: 0x3B83146, 0x3B83430: 0x3B83489,
    0x3B83570: 0x3B8365B, 0x3B83660: 0x3B836B1, 0x3B836C0: 0x3B83A77,
    0x3B83F20: 0x3B83F79, 0x3B83F80: 0x3B8406B, 0x3B84070: 0x3B84162,
    0x3B842A0: 0x3B8436A, 0x3B84370: 0x3B848FB, 0x3B84900: 0x3B8494D,
    0x3B84950: 0x3B849B5, 0x3B84CF0: 0x3B84CFC, 0x3BCA2D0: 0x3BCA365,
    0x3BCA370: 0x3BCA79B, 0x3BCA7A0: 0x3BCA7ED, 0x3BCC9C0: 0x3BCCA09,
    0x3BCCA10: 0x3BCCC05, 0x3BCCF30: 0x3BCCF81, 0x3BCCF90: 0x3BCD023,
    0x3BCD030: 0x3BCD085, 0x3BCD090: 0x3BCD147, 0x3BCD150: 0x3BCD24B,
    0x3C4D910: 0x3C4D961, 0x3C4E0F0: 0x3C4E4A7, 0x3C51940: 0x3C51CF7,
    0x3C54A00: 0x3C54DB7, 0x3C56450: 0x3C56807, 0x3C57350: 0x3C57707,
    0x3C59160: 0x3C59517, 0x3C5B6F0: 0x3C5BAA7, 0x3C5EF30: 0x3C5F2E7,
    0x3C60D30: 0x3C610E7, 0x3C632B0: 0x3C63667, 0x3C63DF0: 0x3C641A7,
    0x3C64930: 0x3C64CE7, 0x3C650B0: 0x3C65467, 0x3C65830: 0x3C65BE7,
    0x3C66370: 0x3C66727, 0x3C67270: 0x3C67627, 0x3C67DC0: 0x3C68177,
    0x3C6A340: 0x3C6A6F7, 0x3C6BD80: 0x3C6C137, 0x3C6C8C0: 0x3C6CC77,
    0x3D1AF00: 0x3D1AF06, 0x3D1AF10: 0x3D1AF16, 0x3D1CA50: 0x3D1CAB5,
    0x3D1CAC0: 0x3D1CEDB, 0x3D1D3E0: 0x3D1D46E, 0x3D1D470: 0x3D1D85B,
    0x3D1D860: 0x3D1D8E6, 0x3D1DD70: 0x3D1DD75, 0x3D1E680: 0x3D1E76B,
    0x3D1E860: 0x3D1E8AD, 0x3D1E8B0: 0x3D1E915, 0x3D251D0: 0x3D2523B,
    0x3D25240: 0x3D253C9, 0x3D25C40: 0x3D25D10, 0x3D2B0A0: 0x3D2B0F5,
    0x3D2B100: 0x3D2B1B7, 0x3D2E180: 0x3D2E1D1, 0x3D2E1E0: 0x3D2E26D,
    0x3D37CE0: 0x3D37D66, 0x3D38B70: 0x3D38BFD, 0x3D5E820: 0x3D5E94A,
    0x3D5E950: 0x3D5E956, 0x3D66DE0: 0x3D66E2D, 0x3D671B0: 0x3D67350,
    0x3D674F0: 0x3D67682, 0x3D698A0: 0x3D69A40, 0x3D6A3F0: 0x3D6A582,
    0x3D6B5C0: 0x3D6B758, 0x3F7A7F0: 0x3F7A83D, 0x3F7A8B0: 0x3F7A915,
    0x41AD060: 0x41AD066, 0x41AD070: 0x41AD3BF, 0x41AD9A0: 0x41ADC68,
    0x41ADC70: 0x41ADE81, 0x41AE280: 0x41AE3DB, 0x41AE850: 0x41AED5C,
    0x41AED60: 0x41AEE9A, 0x41D6130: 0x41D617D, 0x41D6980: 0x41D698C,
    0x41F7BE0: 0x41F7C2D, 0x41F8040: 0x41F8046, 0x41F8050: 0x41F8056,
    0x43025F0: 0x43025F6, 0x4302E60: 0x4302E66, 0x4302E70: 0x4302E76,
    0x4303710: 0x4303716, 0x4303720: 0x4303726, 0x4303B70: 0x4303B76,
    0x4303B80: 0x4303B86, 0x4303B90: 0x4303BB3, 0x4306170: 0x43061D5,
    0x4306A30: 0x4306A95, 0x430B920: 0x430B92C, 0x43C6A00: 0x43C6A4D,
    0x43C6A50: 0x43C6AB5, 0x43CE3F0: 0x43CE413, 0x43D2990: 0x43D29E1,
    0x43D34F0: 0x43D3545, 0x43D3550: 0x43D3607, 0x43D6930: 0x43D6936,
    0x43D9E90: 0x43D9FB6, 0x4428440: 0x4428489, 0x4428490: 0x4428513,
    0x44EBFC0: 0x44EC009, 0x45049C0: 0x4504C63, 0x45070A0: 0x45070ED,
    0x450E0E0: 0x450E12D, 0x450E130: 0x450E327, 0x450E540: 0x450E737,
    0x450ED50: 0x450ED9D, 0x450F510: 0x450F89C, 0x450FC30: 0x450FFBC,
    0x4510730: 0x4510ABC, 0x4511E20: 0x4512200, 0x45127D0: 0x451281D,
    0x4512820: 0x451286D, 0x4512960: 0x45129AD, 0x4512A50: 0x4512A9D,
    0x4513070: 0x45130E4, 0x4513470: 0x45134E3, 0x45138F0: 0x4513964,
    0x4513D70: 0x4513DE5, 0x4513DF0: 0x4513E66, 0x45140F0: 0x4514166,
    0x4514470: 0x45144E5, 0x4514770: 0x45147E6, 0x4514DF0: 0x4514E65,
    0x457D470: 0x457D476, 0x457D480: 0x457D486, 0x459C7D0: 0x459C7D6,
    0x459C7F0: 0x459C7F6, 0x459C900: 0x459C951, 0x459C960: 0x459C966,
    0x459CA80: 0x459CA86, 0x45A8D00: 0x45A8D0C, 0x46A0FB0: 0x46A1001,
    0x46A1300: 0x46A158F, 0x46A1D60: 0x46A1FEF, 0x46A1FF0: 0x46A227F,
    0x46A2280: 0x46A250F, 0x46A2CC0: 0x46A2F4F, 0x46A31E0: 0x46A3478,
    0x46A3EC0: 0x46A414F, 0x46A5350: 0x46A55DF, 0x46A5B10: 0x46A5DA8,
    0x46F4510: 0x46F455D, 0x46F46D0: 0x46F471D, 0x46F4720: 0x46F476D,
    0x46F47F0: 0x46F486A, 0x46F4870: 0x46F48EA, 0x46F4A70: 0x46F4AEA,
    0x46F5440: 0x46F548D, 0x46F5490: 0x46F54F5, 0x4713910: 0x471395D,
    0x4713960: 0x47139C5, 0x47192E0: 0x47192E5,
}

# Descriptor table: va -> (drop, size, align, visit, create) (148 descriptors).
DESCRIPTORS = {
    0x6468F98: (0x0, 0x8, 8, 0x459CA80, 0x459C7F0),
    0x646A3F8: (0x0, 0x8, 8, 0x4303720, 0x4303710),
    0x6473FF8: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),
    0x6474020: (0x0, 0x8, 8, 0x4302E70, 0x4302E60),
    0x64741A0: (0x0, 0x18, 8, 0x4306A30, 0x41F7BE0),
    0x64741C8: (0x0, 0x8, 8, 0x141B3C0, 0x141B3B0),
    0x6474218: (0x0, 0x0, 1, 0x3B84CF0, 0x41AD060),
    0x6474240: (0x3CEF190, 0x40, 8, 0x46F4A70, 0x46F46D0),
    0x6474268: (0x3D09A70, 0x18, 8, 0x141B610, 0x141B600),
    0x6474290: (0x0, 0x15, 1, 0x4514DF0, 0x4512A50),
    0x64742B8: (0x0, 0x8, 8, 0x1419900, 0x14196D0),
    0x64742E0: (0x0, 0x8, 8, 0x3B83140, 0x3B83130),
    0x6474308: (0x3CF04F0, 0x18, 8, 0x450F510, 0x45070A0),
    0x6474330: (0x3CF20E0, 0x18, 8, 0x450FC30, 0x45070A0),
    0x6474358: (0x0, 0xC, 4, 0x3D5E950, 0x3D5E820),
    0x6474380: (0x0, 0x1, 1, 0x1419D40, 0x14193F0),
    0x64743A8: (0x3CF3290, 0x20, 8, 0x47192E0, 0x459C900),
    0x64743F8: (0x0, 0x8, 8, 0x3B83140, 0x3B83130),
    0x6474420: (0x3D12590, 0x20, 8, 0x4428490, 0x4428440),
    0x6474448: (0x3CFB4F0, 0x20, 8, 0x3C60D30, 0x3B83660),
    0x6474470: (0x3D139B0, 0x18, 8, 0x4510730, 0x45070A0),
    0x6474498: (0x3CF0680, 0x48, 8, 0x46A1300, 0x46A0FB0),
    0x64744C0: (0x3CF0680, 0x48, 8, 0x46A1FF0, 0x46A0FB0),
    0x64744E8: (0x3CF7210, 0x48, 8, 0x46A31E0, 0x46A0FB0),
    0x6474510: (0x3CF8520, 0x48, 8, 0x46A1D60, 0x46A0FB0),
    0x6475958: (0x3D09CE0, 0x360, 8, 0x3D1CAC0, 0x3BCA2D0),
    0x6475980: (0x3CEECD0, 0x48, 8, 0x46A2CC0, 0x46A0FB0),
    0x64759A8: (0x3CEFDB0, 0x20, 8, 0x3C650B0, 0x3B83660),
    0x64759D0: (0x3CF0580, 0x20, 8, 0x3C67270, 0x3B83660),
    0x64759F8: (0x3D16550, 0x20, 8, 0x3C6A340, 0x3B83660),
    0x6475A20: (0x0, 0x10, 8, 0x4513DF0, 0x45127D0),
    0x6475A48: (0x3D13400, 0x18, 8, 0x4511E20, 0x450ED50),
    0x6475A70: (0x3CF5FA0, 0x20, 8, 0x3C59160, 0x3B83660),
    0x6475A98: (0x0, 0x10, 8, 0x4513470, 0x45127D0),
    0x6475AC0: (0x3CED890, 0x20, 8, 0x3C64930, 0x3B83660),
    0x6475AE8: (0x3D113C0, 0x20, 8, 0x3B836C0, 0x3B83660),
    0x6475B10: (0x3CED580, 0x118, 8, 0x3BCD150, 0x3B83430),
    0x6475B60: (0x0, 0x15, 1, 0x4514470, 0x4512A50),
    0x6475C18: (0x3D11360, 0x90, 8, 0x3B83570, 0x3B83430),
    0x6475C40: (0x0, 0x8, 8, 0x3B83140, 0x3B83130),
    0x6475C68: (0x3CFD620, 0x48, 8, 0x46A5B10, 0x46A0FB0),
    0x6475C90: (0x3CF0680, 0x48, 8, 0x46A2280, 0x46A0FB0),
    0x6475CB8: (0x3CFDB60, 0x48, 8, 0x46A3EC0, 0x46A0FB0),
    0x6475CE0: (0x3CF1F70, 0x20, 8, 0x450E540, 0x450E0E0),
    0x6475D08: (0x3CF1F70, 0x20, 8, 0x450E130, 0x450E0E0),
    0x6476BC0: (0x0, 0x14, 1, 0x41F8050, 0x43025F0),
    0x6476C38: (0x3D0D190, 0xA0, 8, 0x3D25240, 0x3D251D0),
    0x6476F30: (0x0, 0x4, 4, 0x150D550, 0x150D540),
    0x6476F58: (0x0, 0x8, 8, 0x43C6A50, 0x43C6A00),
    0x6477070: (0x0, 0x14, 1, 0x141B9B0, 0x141B9A0),
    0x64771B0: (0x0, 0x1, 1, 0x3D25C40, 0x3BCC9C0),
    0x6477228: (0x0, 0x8, 8, 0x4303B70, 0x4303710),
    0x64772C8: (0x0, 0x1, 1, 0x45049C0, 0x44EBFC0),
    0x6477368: (0x3D09A70, 0x18, 8, 0x43CE3F0, 0x43D6930),
    0x6477390: (0x3D10F50, 0x80, 8, 0x43D3550, 0x43D34F0),
    0x64778E0: (0x0, 0x10, 1, 0x3D1AF10, 0x3D1AF00),
    0x64779A8: (0x0, 0x14, 1, 0x41F8050, 0x41F8040),
    0x64779D0: (0x3D11B20, 0x50, 8, 0x3B84070, 0x3B83430),
    0x6477AE8: (0x0, 0x18, 8, 0x3D37CE0, 0x3B83660),
    0x6477B38: (0x0, 0x1, 1, 0x1419620, 0x14193F0),
    0x6477B60: (0x0, 0x20, 8, 0x3D2B100, 0x3D2B0A0),
    0x6477BD8: (0x0, 0x14, 1, 0x150D9E0, 0x150D9D0),
    0x6477C28: (0x0, 0x15, 1, 0x3D1E8B0, 0x3D1E860),
    0x6477CA0: (0x0, 0x10, 8, 0x37BA370, 0x35C3150),
    0x6477CF0: (0x0, 0x10, 8, 0x37BAAB0, 0x35C3150),
    0x6477D40: (0x0, 0x1, 1, 0x3BCCA10, 0x3BCC9C0),
    0x6477DB8: (0x3D0FA90, 0x58, 8, 0x3D38B70, 0x3B83660),
    0x6477DE0: (0x3D09A70, 0x18, 8, 0x4303B90, 0x4303B80),
    0x6478088: (0x0, 0x8, 8, 0x3F7A8B0, 0x3F7A7F0),
    0x64782D8: (0x0, 0x10, 8, 0x46F47F0, 0x46F4510),
    0x6478300: (0x3D10330, 0x18, 8, 0x3D674F0, 0x3D66DE0),
    0x6478328: (0x3D0AAF0, 0x18, 8, 0x3D1DD70, 0x3B84900),
    0x6478350: (0x3D16290, 0x20, 8, 0x3C5EF30, 0x3B83660),
    0x6478378: (0x3D0F2B0, 0x18, 8, 0x3D671B0, 0x3D66DE0),
    0x64783A0: (0x3CF3840, 0x20, 8, 0x3C6C8C0, 0x3B83660),
    0x64783C8: (0x3D149E0, 0x20, 8, 0x3C67DC0, 0x3B83660),
    0x64783F0: (0x3D14310, 0x20, 8, 0x3C6BD80, 0x3B83660),
    0x6478418: (0x3CEE4D0, 0x20, 8, 0x3C54A00, 0x3B83660),
    0x6478440: (0x3D11EE0, 0x1D8, 8, 0x3B84370, 0x3B842A0),
    0x6478468: (0x3CEDD80, 0x20, 8, 0x3C4E0F0, 0x3B83660),
    0x6478490: (0x3D14190, 0x48, 8, 0x46A5350, 0x46A0FB0),
    0x64784E0: (0x3D0AA10, 0x20, 8, 0x3D1D860, 0x3B83660),
    0x6478508: (0x3D0F2B0, 0x18, 8, 0x3D698A0, 0x3D66DE0),
    0x6478530: (0x0, 0x16, 1, 0x4513D70, 0x4512960),
    0x6478558: (0x3D106B0, 0x18, 8, 0x45138F0, 0x45070A0),
    0x6478580: (0x0, 0x10, 8, 0x45140F0, 0x45127D0),
    0x64785A8: (0x3CEF420, 0x20, 8, 0x4514770, 0x450E0E0),
    0x64785D0: (0x3D115F0, 0x70, 8, 0x4513070, 0x4512820),
    0x6478648: (0x3D0FC80, 0x18, 8, 0x3D6A3F0, 0x3D66DE0),
    0x64786C0: (0x0, 0x1, 1, 0x1419620, 0x14193F0),
    0x6478A48: (0x3D163E0, 0x20, 8, 0x3C51940, 0x3B83660),
    0x6478A70: (0x3CEFE60, 0x20, 8, 0x3C63DF0, 0x3B83660),
    0x64793D0: (0x3D12D90, 0x5F0, 8, 0x3BCA370, 0x3BCA2D0),
    0x6479628: (0x3D0F040, 0x20, 8, 0x37B9D20, 0x35C4070),
    0x6479678: (0x3CF0410, 0x20, 8, 0x3C632B0, 0x3B83660),
    0x64796F0: (0x0, 0x8, 8, 0x4713960, 0x4713910),
    0x6479718: (0x3D16010, 0x20, 8, 0x3C5B6F0, 0x3B83660),
    0x6479F20: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),
    0x6479F98: (0x0, 0x8, 8, 0x4302E70, 0x4302E60),
    0x6479FE8: (0x0, 0x20, 8, 0x3D1CA50, 0x3BCA7A0),
    0x647A358: (0x0, 0x8, 8, 0x457D480, 0x457D470),
    0x647A470: (0x3D95360, 0x18, 8, 0x141B610, 0x141B600),
    0x647A628: (0x3D8E1F0, 0x158, 8, 0x3D1D470, 0x3D1D3E0),
    0x647ADA0: (0x3F42AB0, 0x20, 8, 0x3B84950, 0x3B84900),
    0x647ADC8: (0x3F38B00, 0x18, 8, 0x141B610, 0x141B600),
    0x647AEE0: (0x0, 0x8, 8, 0x4302E70, 0x4302E60),
    0x6482708: (0x0, 0xC, 4, 0x3D5E950, 0x3D5E820),
    0x64828C8: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),
    0x6482968: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),
    0x6484948: (0x0, 0x8, 8, 0x141B3C0, 0x141B3B0),
    0x6484B28: (0x0, 0x0, 1, 0x41D6980, 0x41AD060),
    0x6487B08: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),
    0x6487B30: (0x0, 0x0, 1, 0x430B920, 0x41AD060),
    0x6488138: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),
    0x6488408: (0x44E3B00, 0x30, 8, 0x43D9E90, 0x43D2990),
    0x6488430: (0x44E1160, 0x18, 8, 0x141B610, 0x141B600),
    0x6488458: (0x44DE7C0, 0x20, 8, 0x3C56450, 0x3C4D910),
    0x64886D8: (0x44E4F90, 0x30, 8, 0x46F4870, 0x46F4720),
    0x6488700: (0x44E1160, 0x18, 8, 0x43CE3F0, 0x43D6930),
    0x648E1F0: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),
    0x648E218: (0x0, 0x8, 8, 0x3B83140, 0x3B83130),
    0x648E268: (0x0, 0x8, 8, 0x3B83140, 0x3B83130),
    0x648E358: (0x0, 0x8, 8, 0x3B83140, 0x3B83130),
    0x648E420: (0x0, 0x8, 8, 0x4302E70, 0x4302E60),
    0x648E538: (0x0, 0x14, 1, 0x41F8050, 0x43025F0),
    0x648E6C0: (0x45341D0, 0x70, 8, 0x3D1E680, 0x3B83430),
    0x648E800: (0x0, 0x10, 8, 0x4306170, 0x41D6130),
    0x648E940: (0x4534020, 0x18, 8, 0x141B610, 0x141B600),
    0x648EA80: (0x0, 0x15, 1, 0x3D1E8B0, 0x3D1E860),
    0x648EB70: (0x0, 0x8, 8, 0x46F5490, 0x46F5440),
    0x648ECD8: (0x45360E0, 0x18, 8, 0x4511E20, 0x450ED50),
    0x648EEB8: (0x0, 0x14, 1, 0x41F8050, 0x41F8040),
    0x648F680: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),
    0x648F6F8: (0x0, 0x14, 1, 0x41F8050, 0x43025F0),
    0x6493098: (0x0, 0x8, 8, 0x4302E70, 0x4302E60),
    0x64930C0: (0x0, 0x8, 8, 0x3B83140, 0x3B83130),
    0x6493160: (0x0, 0x8, 8, 0x3B83140, 0x3B83130),
    0x6493188: (0x46EE8F0, 0x68, 8, 0x3B83F80, 0x3B83F20),
    0x64931B0: (0x0, 0x8, 8, 0x3B83140, 0x3B83130),
    0x64931D8: (0x0, 0x8, 8, 0x459C960, 0x459C7D0),
    0x6493278: (0x46ED410, 0x50, 8, 0x3D2E1E0, 0x3D2E180),
    0x64932C8: (0x46EE6D0, 0x90, 8, 0x3B83570, 0x3B83430),
    0x6493368: (0x0, 0x8, 8, 0x3B83140, 0x3B83130),
    0x6493390: (0x46EF0B0, 0x50, 8, 0x3BCD090, 0x3BCD030),
    0x64934D0: (0x46EC7C0, 0x18, 8, 0x141B610, 0x141B600),
    0x6493548: (0x46EF030, 0xB0, 8, 0x3BCCF90, 0x3BCCF30),
    0x6493A18: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),
    0x6493A40: (0x0, 0x0, 1, 0x45A8D00, 0x41AD060),
}

LEAF_CREATES = {
    0x14193F0, 0x14196D0, 0x141A020, 0x141B3B0, 0x141B600, 0x141B9A0,
    0x150D540, 0x150D9D0, 0x3B83130, 0x3D1AF00, 0x3D5E820, 0x41AD060,
    0x41F8040, 0x43025F0, 0x4302E60, 0x4303710, 0x4303B80, 0x43D6930,
    0x457D470, 0x459C7D0, 0x459C7F0,
}

GOT_SLOTS = [
    0x648E5D8, 0x648E5E0, 0x648E5E8, 0x648E5F0,
    ALLOC_SLOT, 0x64DF488, 0x64DF490, OOM_SLOT, FREE_SLOT,
    0x64DF4A8, 0x64DF4B0, 0x64DF4B8, 0x64DF4C0, 0x64DF4F8,
    MEMCPY_SLOT, 0x64DF530, 0x64DF538, 0x64DF550, 0x64DF560,
    CLOCK_SLOT, 0x64DF5D8, 0x64DF5F8, 0x64DF600, 0x64DF830, GROW_SLOT,
]

REAL_EXEC_FNS = frozenset(set(FDE_RANGES) - LEAF_CREATES)

# Pure-Python BLAKE3 + MessagePack reduction encoder matching node115-abci::abci_hash.
_B3_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
_B3_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _b3_g(s, a, b, c, d, mx, my):
    s[a] = (s[a] + s[b] + mx) & 0xFFFFFFFF
    s[d] = _rotr(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & 0xFFFFFFFF
    s[d] = _rotr(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr(s[b] ^ s[c], 7)


def _b3_compress(cv, block, counter, blen, flags):
    m = list(struct.unpack("<16I", block))
    s = list(cv) + list(_B3_IV[:4]) + [counter & 0xFFFFFFFF, counter >> 32, blen, flags]
    for _ in range(7):
        _b3_g(s, 0, 4, 8, 12, m[0], m[1]); _b3_g(s, 1, 5, 9, 13, m[2], m[3])
        _b3_g(s, 2, 6, 10, 14, m[4], m[5]); _b3_g(s, 3, 7, 11, 15, m[6], m[7])
        _b3_g(s, 0, 5, 10, 15, m[8], m[9]); _b3_g(s, 1, 6, 11, 12, m[10], m[11])
        _b3_g(s, 2, 7, 8, 13, m[12], m[13]); _b3_g(s, 3, 4, 9, 14, m[14], m[15])
        m = [m[i] for i in _B3_PERM]
    return [(s[i] ^ s[i + 8]) & 0xFFFFFFFF for i in range(8)]


def _b3_chunk(data, counter, is_root):
    cv = list(_B3_IV)
    if not data:
        return _b3_compress(cv, b"\x00" * 64, counter, 0, 1 | 2 | (8 if is_root else 0))
    nblocks = (len(data) + 63) // 64
    for i in range(nblocks):
        chunk = data[i * 64:(i + 1) * 64]
        fl = (1 if i == 0 else 0) | (2 if i == nblocks - 1 else 0) | (8 if is_root and i == nblocks - 1 else 0)
        cv = _b3_compress(cv, chunk + b"\x00" * (64 - len(chunk)), counter, len(chunk), fl)
    return cv


def blake3(data):
    if len(data) <= 1024:
        return struct.pack("<8I", *_b3_chunk(data, 0, True))
    stack = []
    nchunks = (len(data) + 1023) // 1024
    for idx in range(nchunks):
        cv = _b3_chunk(data[idx * 1024:(idx + 1) * 1024], idx, False)
        total = idx + 1
        if idx < nchunks - 1:
            while total % 2 == 0:
                left = stack.pop()
                cv = _b3_compress(_B3_IV, struct.pack("<8I8I", *(left + cv)), 0, 64, 4)
                total //= 2
            stack.append(cv)
        else:
            while len(stack) > 1:
                left = stack.pop()
                cv = _b3_compress(_B3_IV, struct.pack("<8I8I", *(left + cv)), 0, 64, 4)
            left = stack.pop()
            return struct.pack("<8I", *_b3_compress(_B3_IV, struct.pack("<8I8I", *(left + cv)), 0, 64, 4 | 8))


def encode_reduction_tree(rows):
    out = bytearray()
    n = len(rows)
    if n < 16:
        out.append(0x90 | n)
    else:
        out.extend(struct.pack(">BH", 0xDC, n))
    for idx, val in rows:
        out.append(0x92)
        out.append(idx)
        if isinstance(val, bytes):
            out.extend(b"\xd9\x420x" + blake3(val).hex().encode("ascii"))
        else:
            out.extend(encode_reduction_tree(val))
    return bytes(out)


def days_from_ce(packed_u32):
    d = struct.unpack("<i", struct.pack("<I", packed_u32))[0]
    y = (d >> 13) - 1
    ordinal = (d >> 4) & 0x1FF
    days = 0
    if y < 0:
        cycles = 1 + (-y) // 400
        y += cycles * 400
        days -= cycles * 146_097
    h = y // 100
    return days + ((y * 1461) >> 2) - h + (h >> 2) + ordinal


def packed_clock_bytes(raw12):
    p, secs, frac = struct.unpack("<III", raw12)
    unix = (days_from_ce(p) - 719_163) * 86_400 + secs
    return struct.pack("<qI", unix, frac)


def check_upstream_captures():
    """Re-run RE-009-node115-locus-context-root-captures/verify.py and bind row 0.2."""
    res = subprocess.run(
        [sys.executable, "-B", str(CAPTURES_PACKET / "verify.py")],
        cwd=ROOT, check=True, capture_output=True, text=True,
    )
    for line in res.stdout.splitlines():
        print(f"  [upstream] {line}")
    with CAPTURES_TSV.open(newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    row = next((r for r in rows if r["path"] == "0.2"), None)
    assert row is not None, "captures.tsv missing 0.2"
    assert row["key"] == "scl", row
    assert int(row["compact_offset"], 16) == 0x80, row
    assert int(row["descriptor"], 16) == 0x64793D0, row
    assert int(row["visit"], 16) == 0x3BCA370, row
    assert int(row["create"], 16) == 0x3BCA2D0, row
    return row


def decode_fde(xi, va):
    start, end = xi.exact_fde(va)
    blob = xi.blob
    insns = []
    pc = start
    while pc < end:
        ins = X.decode(lambda a, n: blob[xi.offset(a):xi.offset(a) + n], pc)
        insns.append(ins)
        pc += ins.size
    assert pc == end, f"FDE {va:#x} unaligned end"
    return start, end, insns


def check_binary_static(xi, rel):
    """Verify all 206 FDEs, 148 descriptors, option tuples, clock thunk, and enum tables."""
    fails = []

    def expect(cond, msg):
        if not cond:
            fails.append(msg)

    for va, want_end in FDE_RANGES.items():
        s, e = xi.exact_fde(va)
        expect((s, e) == (va, want_end), f"FDE {va:#x}: [{s:#x}, {e:#x}) != [{va:#x}, {want_end:#x})")

    for desc, (drop, size, align, visit, create) in DESCRIPTORS.items():
        if drop == 0:
            raw_drop = int.from_bytes(read_va(xi.blob, desc, 8), "little")
            expect(raw_drop == 0 and desc not in rel, f"desc {desc:#x} drop != 0")
        else:
            expect(rel.get(desc) == drop, f"desc {desc:#x} drop {rel.get(desc)} != {drop:#x}")
        got_size = int.from_bytes(read_va(xi.blob, desc + 0x08, 8), "little")
        got_align = int.from_bytes(read_va(xi.blob, desc + 0x10, 8), "little")
        expect(got_size == size, f"desc {desc:#x} size {got_size:#x} != {size:#x}")
        expect(got_align == align, f"desc {desc:#x} align {got_align:#x} != {align:#x}")
        expect(rel.get(desc + 0x18) == visit, f"desc {desc:#x} visit {rel.get(desc + 0x18)} != {visit:#x}")
        expect(rel.get(desc + 0x20) == create, f"desc {desc:#x} create {rel.get(desc + 0x20)} != {create:#x}")

    # Option tag tuples: 0x648e5d8 -> (ptr->1u64, 0x648e1f0), 0x648e5e8 -> (ptr->0u64, 0x648e1f0).
    for tuple_va, want_val in ((0x648E5D8, 1), (0x648E5E8, 0)):
        val_ptr = rel.get(tuple_va)
        desc_ptr = rel.get(tuple_va + 8)
        expect(val_ptr is not None and desc_ptr == 0x648E1F0, f"opt tuple {tuple_va:#x} reloc mismatch")
        if val_ptr is not None:
            got_val = int.from_bytes(read_va(xi.blob, val_ptr, 8), "little")
            expect(got_val == want_val, f"opt tuple {tuple_va:#x} val {got_val} != {want_val}")

    # Clock thunk 0x3d5e950 -> GOT slot 0x64df5a0 -> 0x141b1e0.
    expect(rel.get(CLOCK_SLOT) == 0x141B1E0, f"clock slot {CLOCK_SLOT:#x} -> {rel.get(CLOCK_SLOT)}")
    _, _, thunk = decode_fde(xi, 0x3D5E950)
    expect(
        len(thunk) == 1 and thunk[0].op == "jmpi" and thunk[0].a == ("m", None, None, 1, CLOCK_SLOT, False),
        "clock thunk 0x3d5e950 mismatch",
    )

    # Top-level scl constructor 0x3bca2d0: allocates 0x150 bytes for 14 children.
    _, _, ctor = decode_fde(xi, 0x3BCA2D0)
    expect(
        any(i.op == "mov" and i.a == ("r", X.RDI) and i.b == ("i", 0x150) for i in ctor[:8])
        and any(i.op == "mov" and i.a == ("m", X.RBX, None, 1, 0x10, False) and i.b == ("i", 14) for i in ctor),
        "scl constructor 0x3bca2d0 alloc/len mismatch",
    )

    # Enum jump tables: 5-arm 0x3bcca10 (0x7b1ea8) and 7-arm 0x45049c0 (0x7d040c).
    for jt_va, arity in ((0x7B1EA8, 5), (0x7D040C, 7)):
        for tag in range(arity):
            disp = struct.unpack("<i", read_va(xi.blob, jt_va + tag * 4, 4))[0]
            target = jt_va + disp
            ins = X.decode(lambda a, n: xi.blob[xi.offset(a):xi.offset(a) + n], target)
            expect(
                ins.op == "mov" and ins.a == ("m", X.RSP, None, 1, 0, False) and ins.b == ("i", tag),
                f"enum table {jt_va:#x} arm {tag} -> {target:#x}: {ins.op} {ins.b}",
            )

    return fails


def execute_scl(xi, scl_buf, heap_init=None, patches=None):
    """Execute #115 0x3bca2d0 + 0x3bca370 end-to-end via tools/x86_115.py."""
    assert len(scl_buf) == 0x5F0
    rel = xi.relative()
    m = X.Machine(xi, patches)
    m.real = REAL_EXEC_FNS
    m.step_limit = 2_000_000
    m.memory.reset(0x400000)

    arena = [H + 0x200000]

    def bump(size):
        p = arena[0]
        arena[0] = (p + max(size, 16) + 15) & ~15
        return p

    for s in GOT_SLOTS:
        if s in rel:
            m.memory.statics[s] = rel[s]
    for d in DESCRIPTORS:
        for off in (0, 24, 32):
            if d + off in rel:
                m.memory.statics[d + off] = rel[d + off]

    def malloc_hook(cpu):
        cpu.regs[X.RAX] = bump(cpu.regs[X.RDI])

    def free_hook(cpu):
        pass

    def oom_hook(cpu):
        raise X.Halt("oom")

    def memcpy_hook(cpu):
        dst, src, n = cpu.regs[X.RDI], cpu.regs[X.RSI], cpu.regs[X.RDX]
        if n:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
        cpu.regs[X.RAX] = dst

    def grow_vec_hook(cpu):
        vec = cpu.regs[X.RDI]
        old_cap, old_ptr, old_len = (
            m.memory.read(vec, 8),
            m.memory.read(vec + 8, 8),
            m.memory.read(vec + 16, 8),
        )
        new_cap = max(4, old_cap * 2)
        new_ptr = bump(new_cap * 16)
        if old_len:
            m.memory.put_bytes(new_ptr, m.memory.bytes_at(old_ptr, old_len * 16))
        m.memory.write(vec, 8, new_cap)
        m.memory.write(vec + 8, 8, new_ptr)

    def leaf_extend_hook(cpu):
        vec, src, n = cpu.regs[X.RDI], cpu.regs[X.RSI], cpu.regs[X.RDX]
        cap, buf, ln = (
            m.memory.read(vec, 8),
            m.memory.read(vec + 8, 8),
            m.memory.read(vec + 16, 8),
        )
        if ln + n > cap:
            new_cap = max(cap * 2, ln + n + 64)
            new_buf = bump(new_cap)
            if ln:
                m.memory.put_bytes(new_buf, m.memory.bytes_at(buf, ln))
            buf = new_buf
            m.memory.write(vec, 8, new_cap)
            m.memory.write(vec + 8, 8, buf)
        if n:
            m.memory.put_bytes(buf + ln, m.memory.bytes_at(src, n))
        m.memory.write(vec + 16, 8, ln + n)
        cpu.regs[X.RAX] = 0

    def drop_hook(cpu):
        tag = m.memory.read(cpu.regs[X.RDI], 8)
        assert tag == UNCREATED, f"dropped non-placeholder: {tag:#x}"

    def make_leaf_hook(cpu):
        out = cpu.regs[X.RDI]
        vec = bump(24)
        buf = bump(4096)
        m.memory.write(vec, 8, 4096)
        m.memory.write(vec + 8, 8, buf)
        m.memory.write(vec + 16, 8, 0)
        m.memory.write(out, 8, NICHE_NONE)
        m.memory.write(out + 8, 8, vec)
        m.memory.write(out + 16, 8, 0)
        cpu.regs[X.RAX] = out

    m.memory.statics[MEMCPY_SLOT] = 0x7200000000
    m.slots[rel[ALLOC_SLOT]] = malloc_hook
    m.slots[rel[FREE_SLOT]] = free_hook
    m.slots[rel[OOM_SLOT]] = oom_hook
    m.slots[0x7200000000] = memcpy_hook
    m.slots[rel[GROW_SLOT]] = grow_vec_hook
    m.slots[rel[0x64DF4A8]] = leaf_extend_hook
    m.calls[DROP_FN] = drop_hook
    for lc in LEAF_CREATES:
        m.slots[lc] = make_leaf_hook

    if heap_init:
        for addr, data in heap_init.items():
            m.memory.put_bytes(addr, data)

    field_va = H + 0x1000
    root_va = H + 0x4000
    m.memory.put_bytes(field_va, scl_buf)

    assert m.run(0x3BCA2D0, {X.RDI: root_va}) == root_va
    ret = m.run(0x3BCA370, {X.RDI: field_va, X.RSI: root_va}) & 0xFF
    if ret != 4:
        return ret, None, m.steps

    def walk(node):
        w0, w1, w2 = (
            m.memory.read(node, 8),
            m.memory.read(node + 8, 8),
            m.memory.read(node + 16, 8),
        )
        if w0 == UNCREATED:
            return None
        if w0 == NICHE_NONE:
            return m.memory.bytes_at(m.memory.read(w1 + 8, 8), m.memory.read(w1 + 16, 8))
        return [(i, c) for i in range(w2) if (c := walk(w1 + 24 * i)) is not None]

    return ret, walk(root_va), m.steps


# Map layouts: (stride, key_len, val_off, parent, keys, vals, val_size, len_off, edges).
M_DATE_PAIR = (0x18, 4, 0x8, 0xB0, 0xB8, 0x0, 0x10, 0xE6, 0xE8)
M_HOLDINGS = (0x60, 8, 0x8, 0x0, 0x8, 0x60, 0x58, 0x42A, 0x430)
M_ADDR_UNIT = (0x20, 20, 0x18, 0x0, 0x60, 0x8, 0x8, 0x13E, 0x140)
M_U64_UNIT = (0x10, 8, 0x8, 0x0, 0x8, 0x60, 0x8, 0xBA, 0xC0)
M_ADDR_INNER = (0x38, 20, 0x18, 0x160, 0x168, 0x0, 0x20, 0x246, 0x248)
M_U64_AB = (0x20, 8, 0x8, 0x0, 0x8, 0x64, 0x15, 0x62, 0x150)
M_ADDR_U64SET = (0x30, 20, 0x18, 0x0, 0x110, 0x8, 0x18, 0x1EE, 0x1F0)
M_U64_TRIPLE = (0x20, 8, 0x8, 0x0, 0x8, 0x60, 0x18, 0x16A, 0x170)
M_BYTES16 = (0x18, 16, 0x10, 0xB0, 0x0, 0xB8, 0x8, 0x112, 0x118)
M_STR_ADDR = (0x30, 24, 0x18, 0x0, 0x8, 0x110, 0x14, 0x1EE, 0x1F0)
M_U64_CLOCK = (0x18, 8, 0x8, 0x0, 0x8, 0x60, 0xC, 0xE6, 0xE8)
M_U64_ENUM2 = (0x10, 8, 0x8, 0x0, 0x8, 0x64, 0x1, 0x62, 0x70)
M_STR_OUTCOME = (0x98, 24, 0x18, 0x580, 0x588, 0x0, 0x80, 0x692, 0x698)
M_STR_ENUM7 = (0x20, 24, 0x18, 0x0, 0x8, 0x114, 0x1, 0x112, 0x120)
M_ADDR_DEPLOY = (0x68, 20, 0x18, 0x370, 0x378, 0x0, 0x50, 0x456, 0x458)
M_ENUM5_SET = (0x20, 1, 0x8, 0x0, 0x114, 0x8, 0x18, 0x112, 0x120)
M_U64_STATS = (0xA8, 8, 0x8, 0x6E0, 0x6E8, 0x0, 0xA0, 0x742, 0x748)
M_DATE_UNIT = (0x10, 4, 0x8, 0x0, 0x60, 0x8, 0x8, 0x8E, 0x90)
M_DATE_SROW = (0x28, 4, 0x8, 0x160, 0x168, 0x0, 0x20, 0x196, 0x198)


class Builder:
    def __init__(self, tree_maps=False):
        self.ptr = H + 0x10000
        self.heap = {}
        self.tree_maps = tree_maps

    def alloc(self, data):
        va = self.ptr
        self.heap[va] = bytes(data)
        self.ptr = (va + max(len(data), 16) + 0xF) & ~0xF
        return va

    def mk_string(self, s):
        b = s.encode("utf-8")
        if not b:
            return struct.pack("<QQQ", 0, 1, 0)
        return struct.pack("<QQQ", len(b) + 4, self.alloc(b), len(b))

    def mk_vec(self, elems):
        if not elems:
            return struct.pack("<QQQ", 0, 1, 0)
        return struct.pack("<QQQ", len(elems) + 2, self.alloc(b"".join(elems)), len(elems))

    def mk_table(self, rows):
        hdr = bytearray(0x48)
        if not rows:
            return bytes(hdr)
        va = self.alloc(b"".join(rows))
        struct.pack_into("<QQQ", hdr, 0, len(rows) + 1, va, len(rows))
        struct.pack_into("<Q", hdr, 0x30, len(rows))
        return bytes(hdr)

    def mk_addr_set(self, addrs, multi_node=False):
        if not addrs:
            return bytes(24)
        if multi_node and len(addrs) >= 3:
            root_va = self.ptr
            self.ptr += 0x200
            left = bytearray(0xE8)
            struct.pack_into("<Q", left, 0, root_va)
            left[8:28] = addrs[0]
            struct.pack_into("<HH", left, 0xE4, 0, 1)
            left_va = self.alloc(left)
            right = bytearray(0xE8)
            struct.pack_into("<Q", right, 0, root_va)
            for i, a in enumerate(addrs[2:]):
                right[8 + i * 20:8 + (i + 1) * 20] = a
            struct.pack_into("<HH", right, 0xE4, 1, len(addrs) - 2)
            right_va = self.alloc(right)
            root = bytearray(0x148)
            root[8:28] = addrs[1]
            struct.pack_into("<HH", root, 0xE4, 0, 1)
            struct.pack_into("<QQ", root, 0xE8, left_va, right_va)
            self.heap[root_va] = bytes(root)
            return struct.pack("<QQQ", root_va, 1, len(addrs))
        leaf = bytearray(0xE8)
        for i, a in enumerate(addrs):
            leaf[8 + i * 20:8 + (i + 1) * 20] = a
        struct.pack_into("<H", leaf, 0xE6, len(addrs))
        return struct.pack("<QQQ", self.alloc(leaf), 0, len(addrs))

    def mk_u64_set(self, vals, multi_node=False):
        if not vals:
            return bytes(24)
        if multi_node and len(vals) >= 3:
            root_va = self.ptr
            self.ptr += 0x100
            left = bytearray(0x68)
            struct.pack_into("<QQ", left, 0, root_va, vals[0])
            struct.pack_into("<HH", left, 0x60, 0, 1)
            left_va = self.alloc(left)
            right = bytearray(0x68)
            struct.pack_into("<Q", right, 0, root_va)
            for i, v in enumerate(vals[2:]):
                struct.pack_into("<Q", right, 8 + i * 8, v)
            struct.pack_into("<HH", right, 0x60, 1, len(vals) - 2)
            right_va = self.alloc(right)
            root = bytearray(0xC8)
            struct.pack_into("<Q", root, 8, vals[1])
            struct.pack_into("<HH", root, 0x60, 0, 1)
            struct.pack_into("<QQ", root, 0x68, left_va, right_va)
            self.heap[root_va] = bytes(root)
            return struct.pack("<QQQ", root_va, 1, len(vals))
        leaf = bytearray(0x68)
        for i, v in enumerate(vals):
            struct.pack_into("<Q", leaf, 8 + i * 8, v)
        struct.pack_into("<H", leaf, 0x62, len(vals))
        return struct.pack("<QQQ", self.alloc(leaf), 0, len(vals))

    def mk_u64_deque(self, vals, cap, head):
        buf = bytearray(cap * 8)
        for i, v in enumerate(vals):
            struct.pack_into("<Q", buf, ((head + i) % cap) * 8, v)
        return struct.pack("<QQQQ", cap, self.alloc(buf), head, len(vals))

    def mk_map(self, entries, stride, key_len, val_off, parent, keys, vals, val_size, len_off, edges):
        if not entries:
            return bytes(32)
        n = len(entries)
        if not self.tree_maps:
            cap = max(n + 2, 4)
            head = cap - 1
            buf = bytearray(cap * stride)
            for i, (k, v) in enumerate(entries):
                base = ((head + i) % cap) * stride
                buf[base:base + key_len] = k
                buf[base + val_off:base + val_off + val_size] = v
            return struct.pack("<QQQQ", cap, self.alloc(buf), head, n)
        pidx_off = len_off - 2
        if n >= 3:
            root_va = self.ptr
            self.ptr = (root_va + edges + 12 * 8 + 0x1F) & ~0xF
            left = bytearray(edges)
            struct.pack_into("<Q", left, parent, root_va)
            left[keys:keys + key_len] = entries[0][0]
            left[vals:vals + val_size] = entries[0][1]
            struct.pack_into("<HH", left, pidx_off, 0, 1)
            left_va = self.alloc(left)
            right = bytearray(edges)
            struct.pack_into("<Q", right, parent, root_va)
            for i, (k, v) in enumerate(entries[2:]):
                right[keys + i * key_len:keys + (i + 1) * key_len] = k
                right[vals + i * val_size:vals + (i + 1) * val_size] = v
            struct.pack_into("<HH", right, pidx_off, 1, n - 2)
            right_va = self.alloc(right)
            root = bytearray(edges + 12 * 8)
            root[keys:keys + key_len] = entries[1][0]
            root[vals:vals + val_size] = entries[1][1]
            struct.pack_into("<HH", root, pidx_off, 0, 1)
            struct.pack_into("<QQ", root, edges, left_va, right_va)
            self.heap[root_va] = bytes(root)
            return struct.pack("<QQQQ", NICHE_NONE, root_va, 1, n)
        leaf = bytearray(edges)
        for i, (k, v) in enumerate(entries):
            leaf[keys + i * key_len:keys + (i + 1) * key_len] = k
            leaf[vals + i * val_size:vals + (i + 1) * val_size] = v
        struct.pack_into("<H", leaf, len_off, n)
        return struct.pack("<QQQQ", NICHE_NONE, self.alloc(leaf), 0, n)


class Spec:
    def __init__(self):
        self.d = defaultdict(bytearray)

    def put(self, path, b):
        self.d[path].extend(b)

    def qword(self, path, v):
        self.put(path, struct.pack("<Q", v))

    def string(self, path, s):
        b = s.encode("utf-8")
        self.qword(path, len(b))
        self.put(path, b)

    def unit(self, path, v):
        self.qword(path + (0,), v)
        self.put(path + (1,), b"")

    def clock(self, path, raw12):
        self.put(path, packed_clock_bytes(raw12))

    def date(self, path, packed):
        self.put(path, struct.pack("<i", days_from_ce(packed)))

    def tree(self):
        items = sorted(self.d.items())

        def build(rows, depth):
            out = []
            i = 0
            while i < len(rows):
                idx = rows[i][0][depth]
                j = i
                while j < len(rows) and rows[j][0][depth] == idx:
                    j += 1
                grp = rows[i:j]
                if len(grp) == 1 and len(grp[0][0]) == depth + 1:
                    out.append((idx, bytes(grp[0][1])))
                else:
                    out.append((idx, build(grp, depth + 1)))
                i = j
            return out

        return build(items, 0)


def pack_date(year, ordinal, flags=0):
    return (((year & 0xFFFFFFFF) << 13) | ((ordinal & 0x1FF) << 4) | (flags & 0xF)) & 0xFFFFFFFF


def make_clock(year, ordinal, secs, frac, flags=0):
    return struct.pack("<III", pack_date(year, ordinal, flags), secs, frac)


def count_leaves(t):
    return 1 if isinstance(t, bytes) else sum(count_leaves(v) for _, v in t)


def build_populated_scl(tree_maps=False):
    b = Builder(tree_maps=tree_maps)
    s = Spec()
    buf = bytearray(0x5F0)

    def mk_deploy_spec_record(p, tag):
        r = bytearray(0x90)
        for i, label in enumerate((f"a{tag}", f"b{tag}")):
            r[i * 0x20:i * 0x20 + 0x18] = b.mk_string(label)
            struct.pack_into("<Q", r, i * 0x20 + 0x18, 7000 + tag * 10 + i)
            s.qword(p + (0, 0, 0), 7000 + tag * 10 + i)
            s.string(p + (0, 0, 1), label)
        s.qword(p + (0, 1), 2)
        r[0x40:0x58] = b.mk_string(f"name{tag}")
        r[0x58:0x70] = b.mk_string(f"desc{tag}")
        f64_bits = 0x3FF0000000000000 + tag
        struct.pack_into("<Q", r, 0x70, f64_bits)
        s.string(p + (1,), f"name{tag}")
        s.string(p + (2,), f"desc{tag}")
        if tag % 2 == 1:
            addr = bytes([0x40 + tag]) * 20
            r[0x78] = 1
            r[0x79:0x79 + 20] = addr
            s.put(p + (3, 0), addr)
            s.qword(p + (3, 1), 1)
        else:
            r[0x78] = 0
            s.qword(p + (3, 1), 0)
        s.qword(p + (4,), f64_bits)
        return bytes(r)

    # [0] SpotMeta (+0x010, 0x360 B)
    meta = bytearray(0x360)
    pc_rows = []
    for i, (a, c, yr, ord_, sc, fr) in enumerate(((10, 11, 2024, 60, 123, 456), (20, 21, 1969, 365, 86399, 999))):
        row = bytearray(0x20)
        struct.pack_into("<QQ", row, 0, a, c)
        clk = make_clock(yr, ord_, sc, fr, flags=i | 0xA)
        row[0x10:0x1C] = clk
        row[0x1C:0x20] = b"\xde\xad\xbe\xef"
        pc_rows.append(bytes(row))
        s.qword((0, 0, 0, 0, 0), a); s.qword((0, 0, 0, 0, 0), c); s.qword((0, 0, 0, 0, 1), 2)
        s.clock((0, 0, 0, 1), clk)
    meta[0x0:0x18] = b.mk_vec(pc_rows)
    s.qword((0, 0, 1), len(pc_rows))

    # [0.1] Vec<0x158B> token_info
    ti0 = bytearray(0x158)
    ti0[0x30:0x48] = b.mk_string("USDC"); ti0[0x48] = 6; ti0[0x49] = 8
    ti0[0x50:0x68] = b.mk_vec([])
    struct.pack_into("<Q", ti0, 0x68, NICHE_NONE)
    struct.pack_into("<Q", ti0, 0x80, NICHE_NONE)
    struct.pack_into("<QQ", ti0, 0xF0, 1000, 1001)
    struct.pack_into("<Q", ti0, 0x118, 1002)
    clk0 = make_clock(2025, 1, 10, 1, flags=0x3)
    ti0[0x120:0x12C] = clk0
    s.qword((0, 1, 0, 0, 1), 0)
    s.string((0, 1, 0, 1, 0), "USDC"); s.put((0, 1, 0, 1, 1), b"\x06"); s.put((0, 1, 0, 1, 2), b"\x08")
    s.qword((0, 1, 0, 2, 1), 0); s.clock((0, 1, 0, 3), clk0); s.unit((0, 1, 0, 4), 1000); s.qword((0, 1, 0, 5), 1001)
    s.qword((0, 1, 0, 6, 1), 0); s.qword((0, 1, 0, 7, 1), 0); s.qword((0, 1, 0, 8, 1), 0)
    s.qword((0, 1, 0, 9, 1), 0); s.qword((0, 1, 0, 10), 1002); s.qword((0, 1, 0, 11, 1), 0); s.qword((0, 1, 0, 12, 1), 0)

    ti1 = bytearray(0x158)
    struct.pack_into("<IIQ", ti1, 0, 1, 0xCAFEBABE, 2000)
    struct.pack_into("<I", ti1, 0x10, 1)
    ti1[0x18:0x30] = b.mk_addr_set([b"\x11" * 20, b"\x12" * 20])
    ti1[0x30:0x48] = b.mk_string("HYPE"); ti1[0x48] = 2; ti1[0x49] = 18
    ti1[0x50:0x68] = b.mk_vec([struct.pack("<Q", 77), struct.pack("<Q", 88)])
    ti1[0x68:0x80] = b.mk_string("full-name")
    ti1[0x80:0x98] = b.mk_string("desc0"); ti1[0x98:0xB0] = b.mk_string("desc1")
    ti1[0xB0:0xC8] = b.mk_vec([b.mk_string("v0"), b.mk_string("")])
    ti1[0xC8:0xE0] = b.mk_string("opt-inner")
    clk12 = make_clock(2026, 42, 999, 123, flags=0x5)
    ti1[0xE0:0xEC] = clk12
    struct.pack_into("<QQ", ti1, 0xF0, 2001, 2002)
    ti1[0x100:0x118] = b.mk_addr_set([b"\x21" * 20])
    struct.pack_into("<Q", ti1, 0x118, 2003)
    clk1 = make_clock(2025, 2, 20, 2, flags=0x7)
    ti1[0x120:0x12C] = clk1
    ti1[0x12C] = 1; ti1[0x12D:0x141] = b"\x22" * 20; ti1[0x141] = 0xAB
    ti1[0x142] = 1; ti1[0x143:0x157] = b"\x23" * 20
    s.put((0, 1, 0, 0, 0), b"\x23" * 20); s.qword((0, 1, 0, 0, 1), 1)
    s.string((0, 1, 0, 1, 0), "HYPE"); s.put((0, 1, 0, 1, 1), b"\x02"); s.put((0, 1, 0, 1, 2), b"\x12")
    s.qword((0, 1, 0, 2, 0), 77); s.qword((0, 1, 0, 2, 0), 88); s.qword((0, 1, 0, 2, 1), 2)
    s.clock((0, 1, 0, 3), clk1); s.unit((0, 1, 0, 4), 2001); s.qword((0, 1, 0, 5), 2002)
    s.put((0, 1, 0, 6, 0, 0), b"\x22" * 20); s.put((0, 1, 0, 6, 0, 1), b"\xab"); s.qword((0, 1, 0, 6, 1), 1)
    s.string((0, 1, 0, 7, 0), "full-name"); s.qword((0, 1, 0, 7, 1), 1)
    s.unit((0, 1, 0, 8, 0), 2000); s.qword((0, 1, 0, 8, 1), 1)
    s.put((0, 1, 0, 9, 0), b"\x21" * 20); s.qword((0, 1, 0, 9, 1), 1)
    s.qword((0, 1, 0, 10), 2003)
    s.put((0, 1, 0, 11, 0, 0), b"\x11" * 20 + b"\x12" * 20); s.qword((0, 1, 0, 11, 0, 1), 2); s.qword((0, 1, 0, 11, 1), 1)
    s.clock((0, 1, 0, 12, 0, 0), clk12)
    s.string((0, 1, 0, 12, 0, 1), "desc0"); s.string((0, 1, 0, 12, 0, 2), "desc1")
    s.string((0, 1, 0, 12, 0, 3, 0), "opt-inner"); s.qword((0, 1, 0, 12, 0, 3, 1), 1)
    s.string((0, 1, 0, 12, 0, 4, 0), "v0"); s.string((0, 1, 0, 12, 0, 4, 0), ""); s.qword((0, 1, 0, 12, 0, 4, 1), 2)
    s.qword((0, 1, 0, 12, 1), 1)
    meta[0x18:0x30] = b.mk_vec([bytes(ti0), bytes(ti1)]); s.qword((0, 1, 1), 2)

    # [0.2..0.10]
    m02 = [(bytes([1]) * 16, struct.pack("<Q", 101)), (bytes([2]) * 16, struct.pack("<Q", 102)), (bytes([3]) * 16, struct.pack("<Q", 103))]
    meta[0x268:0x288] = b.mk_map(m02, *M_BYTES16)
    for k, v in m02:
        s.put((0, 2, 0), k); s.put((0, 2, 1), v)
    s.qword((0, 2, 2), 3)

    meta[0x30:0x48] = b.mk_vec([struct.pack("<Q", 301), struct.pack("<Q", 302)])
    s.qword((0, 3, 0), 301); s.qword((0, 3, 0), 302); s.qword((0, 3, 1), 2)
    meta[0x358] = 1; s.put((0, 4), b"\x01")

    m05 = [(struct.pack("<Q", 5), struct.pack("<Q", 55)), (struct.pack("<Q", 6), struct.pack("<Q", 66))]
    meta[0x288:0x2A8] = b.mk_map(m05, *M_U64_UNIT)
    s.qword((0, 5, 0), 5); s.unit((0, 5, 1), 55); s.qword((0, 5, 0), 6); s.unit((0, 5, 1), 66); s.qword((0, 5, 2), 2)

    meta[0x328:0x340] = b.mk_u64_set([10, 20, 30], multi_node=True)
    for v in (10, 20, 30):
        s.qword((0, 6, 0), v)
    s.qword((0, 6, 1), 3)

    m07 = [(b.mk_string("alpha"), b"\x31" * 20), (b.mk_string("beta"), b"\x32" * 20)]
    meta[0x2A8:0x2C8] = b.mk_map(m07, *M_STR_ADDR)
    s.string((0, 7, 0), "alpha"); s.put((0, 7, 1), b"\x31" * 20)
    s.string((0, 7, 0), "beta"); s.put((0, 7, 1), b"\x32" * 20); s.qword((0, 7, 2), 2)

    c08 = make_clock(2025, 100, 42, 7, flags=0xF)
    meta[0x2C8:0x2E8] = b.mk_map([(struct.pack("<Q", 88), c08)], *M_U64_CLOCK)
    s.qword((0, 8, 0), 88); s.clock((0, 8, 1), c08); s.qword((0, 8, 2), 1)

    meta[0x340:0x358] = b.mk_u64_set([99])
    s.qword((0, 9, 0), 99); s.qword((0, 9, 1), 1)

    meta[0x2E8:0x308] = b.mk_map([(struct.pack("<Q", 1), b"\x00"), (struct.pack("<Q", 2), b"\x01")], *M_U64_ENUM2)
    s.qword((0, 10, 0), 1); s.qword((0, 10, 1, 0), 0)
    s.qword((0, 10, 0), 2); s.qword((0, 10, 1, 0), 1); s.qword((0, 10, 2), 2)

    # [0.11] 0x1d8B 21-child struct
    dep = bytearray(0x1D8)
    for idx, off in ((0, 0x160), (1, 0x168), (2, 0x170), (4, 0x178), (5, 0x180),
                     (7, 0x188), (8, 0x190), (9, 0x198), (10, 0x1A0), (11, 0x1A8), (12, 0x1B0)):
        struct.pack_into("<Q", dep, off, 1100 + idx); s.qword((0, 11, idx), 1100 + idx)
    for idx, off, val in ((3, 0x1D0, 1), (6, 0x1D1, 0), (13, 0x1D2, 1)):
        dep[off] = val; s.put((0, 11, idx), bytes([val]))

    out_entries = []
    for arm, key_str in ((0, "k0"), (1, "k1"), (2, "k2")):
        val = bytearray(0x80)
        val[0x0:0x18] = b.mk_string(f"sa{arm}"); val[0x18:0x30] = b.mk_string(f"sb{arm}")
        val[0x30:0x50] = b.mk_map([(b.mk_string(f"e{arm}"), bytes([arm * 2]))], *M_STR_ENUM7)
        if arm == 0:
            val[0x50:0x68] = b.mk_string("p0"); val[0x68:0x80] = b.mk_string("p1")
            s.string((0, 11, 14, 0, 1, 0, 0, 0), "p0"); s.string((0, 11, 14, 0, 1, 0, 0, 0), "p1")
            s.qword((0, 11, 14, 0, 1, 0, 0, 1), 2); s.qword((0, 11, 14, 0, 1, 0, 2), 0)
        elif arm == 1:
            struct.pack_into("<Q", val, 0x50, NICHE_NONE); s.qword((0, 11, 14, 0, 1, 0, 2), 1)
        else:
            struct.pack_into("<Q", val, 0x50, NICHE_NONE + 1)
            val[0x58:0x70] = b.mk_string("arm2str")
            s.string((0, 11, 14, 0, 1, 0, 1), "arm2str"); s.qword((0, 11, 14, 0, 1, 0, 2), 2)
        s.string((0, 11, 14, 0, 0), key_str)
        s.string((0, 11, 14, 0, 1, 1), f"sa{arm}"); s.string((0, 11, 14, 0, 1, 2), f"sb{arm}")
        s.string((0, 11, 14, 0, 1, 3, 0), f"e{arm}"); s.qword((0, 11, 14, 0, 1, 3, 1, 0), arm * 2); s.qword((0, 11, 14, 0, 1, 3, 2), 1)
        out_entries.append((b.mk_string(key_str), bytes(val)))
    dep[0x120:0x140] = b.mk_map(out_entries, *M_STR_OUTCOME); s.qword((0, 11, 14, 0, 2), 3)

    dv = bytearray(0x50)
    dv[0x0:0x18] = b.mk_string("d15")
    dv[0x18:0x38] = b.mk_map([(b"\x03", b.mk_addr_set([b"\x51" * 20]))], *M_ENUM5_SET)
    struct.pack_into("<Q", dv, 0x38, 1500)
    clk15 = make_clock(2025, 200, 10, 20, flags=0x9)
    dv[0x40:0x4C] = clk15; dv[0x4C] = 1
    dep[0x140:0x160] = b.mk_map([(b"\x50" * 20, bytes(dv))], *M_ADDR_DEPLOY)
    s.put((0, 11, 15, 0), b"\x50" * 20); s.clock((0, 11, 15, 1, 0), clk15); s.qword((0, 11, 15, 1, 1), 1500)
    s.string((0, 11, 15, 1, 2), "d15"); s.put((0, 11, 15, 1, 3), b"\x01")
    s.qword((0, 11, 15, 1, 4, 0, 0), 3); s.put((0, 11, 15, 1, 4, 1, 0), b"\x51" * 20)
    s.qword((0, 11, 15, 1, 4, 1, 1), 1); s.qword((0, 11, 15, 1, 4, 2), 1); s.qword((0, 11, 15, 2), 1)

    dep[0x1B8:0x1D0] = b.mk_u64_set([160, 161])
    s.qword((0, 11, 16, 0), 160); s.qword((0, 11, 16, 0), 161); s.qword((0, 11, 16, 1), 2)

    dep[0x0:0x48] = b.mk_table([struct.pack("<QQQ", 0x1111, 170, 171)])
    s.qword((0, 11, 17, 0), 170); s.qword((0, 11, 17, 1), 171); s.qword((0, 11, 17, 2), 1)
    dep[0x48:0x90] = b.mk_table([struct.pack("<QQQ", 0x2222, 180, 181)])
    s.qword((0, 11, 18, 0), 180); s.qword((0, 11, 18, 1), 181); s.qword((0, 11, 18, 2), 1)

    r19a = bytearray(0xA0); r19a[0:0x90] = mk_deploy_spec_record((0, 11, 19, 1), 0); struct.pack_into("<Q", r19a, 0x98, 190)
    r19b = bytearray(0xA0); r19b[0:0x90] = mk_deploy_spec_record((0, 11, 19, 1), 1); struct.pack_into("<Q", r19b, 0x98, 191)
    dep[0x90:0xD8] = b.mk_table([bytes(r19a), bytes(r19b)])
    s.qword((0, 11, 19, 0), 190); s.qword((0, 11, 19, 0), 191); s.qword((0, 11, 19, 2), 2)

    r20 = bytearray(0x78)
    r20[0x0:0x18] = b.mk_string("u20a"); r20[0x18:0x30] = b.mk_string("u20b")
    struct.pack_into("<Q", r20, 0x30, 2020)
    r20[0x38:0x50] = b.mk_u64_set([201]); r20[0x50:0x68] = b.mk_u64_set([202, 203])
    struct.pack_into("<Q", r20, 0x70, 200)
    dep[0xD8:0x120] = b.mk_table([bytes(r20)])
    s.qword((0, 11, 20, 0), 200); s.string((0, 11, 20, 1, 0), "u20a"); s.string((0, 11, 20, 1, 1), "u20b")
    s.qword((0, 11, 20, 1, 2), 2020); s.qword((0, 11, 20, 1, 3, 0), 201); s.qword((0, 11, 20, 1, 3, 1), 1)
    s.qword((0, 11, 20, 1, 4, 0), 202); s.qword((0, 11, 20, 1, 4, 0), 203); s.qword((0, 11, 20, 1, 4, 1), 2); s.qword((0, 11, 20, 2), 1)
    meta[0x48:0x220] = dep

    # [0.12] & [0.13]
    sv = bytearray(0xA0)
    d12a, d12b = pack_date(2025, 10, 3), pack_date(2025, 11, 5)
    sv[0x0:0x20] = b.mk_map([(struct.pack("<I", d12a), struct.pack("<Q", 1201))], *M_DATE_UNIT)
    srow = bytearray(0x20); struct.pack_into("<QQQ", srow, 0, 1210, 1211, 1212); srow[0x18] = 1
    sv[0x20:0x40] = b.mk_map([(struct.pack("<I", d12b), bytes(srow))], *M_DATE_SROW)
    struct.pack_into("<Q", sv, 0x40, 1202)
    sv[0x48:0x5C] = b"\x61" * 20; sv[0x5C:0x70] = b"\x62" * 20; sv[0x70:0x84] = b"\x63" * 20; sv[0x84:0x98] = b"\x64" * 20; sv[0x98] = 1
    meta[0x308:0x328] = b.mk_map([(struct.pack("<Q", 12), bytes(sv))], *M_U64_STATS)
    s.qword((0, 12, 0), 12)
    for i, ch in enumerate((0x61, 0x62, 0x63, 0x64)):
        s.put((0, 12, 1, i), bytes([ch]) * 20)
    s.put((0, 12, 1, 4), b"\x01")
    s.date((0, 12, 1, 5, 0), d12a); s.unit((0, 12, 1, 5, 1), 1201); s.qword((0, 12, 1, 5, 2), 1)
    s.unit((0, 12, 1, 6), 1202); s.date((0, 12, 1, 7, 0), d12b)
    s.unit((0, 12, 1, 7, 1, 0), 1210); s.qword((0, 12, 1, 7, 1, 1), 1211)
    s.unit((0, 12, 1, 7, 1, 2), 1212); s.put((0, 12, 1, 7, 1, 3), b"\x01")
    s.qword((0, 12, 1, 7, 2), 1); s.qword((0, 12, 2), 1)

    r13 = bytearray(0x38); r13[0:0x18] = b.mk_string("meta13"); struct.pack_into("<Q", r13, 0x18, 0x5555); r13[0x20:0x34] = b"\x65" * 20
    meta[0x220:0x268] = b.mk_table([bytes(r13)])
    s.put((0, 13, 0), b"\x65" * 20); s.string((0, 13, 1), "meta13"); s.qword((0, 13, 2), 1)
    buf[0x10:0x370] = meta

    # [1] user_states Table (+0x370)
    ur = bytearray(0x70)
    ur[0:0x20] = b.mk_map([(struct.pack("<Q", 7), struct.pack("<QQQ", 701, 702, 703))], *M_U64_TRIPLE)
    ud = pack_date(2025, 50, 2)
    ur[0x20:0x40] = b.mk_map([(struct.pack("<I", ud), struct.pack("<QQ", 801, 802))], *M_DATE_PAIR)
    struct.pack_into("<QQQ", ur, 0x40, 901, 902, 0x9999)
    ur[0x58:0x6C] = b"\x71" * 20
    buf[0x370:0x3B8] = b.mk_table([bytes(ur)])
    s.put((1, 0), b"\x71" * 20)
    s.qword((1, 1, 0, 0), 7); s.unit((1, 1, 0, 1, 0), 701); s.unit((1, 1, 0, 1, 1), 702); s.unit((1, 1, 0, 1, 2), 703); s.qword((1, 1, 0, 2), 1)
    s.date((1, 1, 1, 0), ud); s.qword((1, 1, 1, 1, 0), 801); s.qword((1, 1, 1, 1, 1), 802); s.qword((1, 1, 1, 2), 1)
    s.qword((1, 1, 2, 0), 901); s.qword((1, 1, 2, 1), 902); s.qword((1, 2), 1)

    # [2] Date -> (u64, u64) (+0x4d0) — 3 entries so tree mode builds height-1 3-node B-tree!
    m2 = [(struct.pack("<I", pack_date(2024, d, d)), struct.pack("<QQ", 20 + d * 2 - 1, 20 + d * 2)) for d in (1, 2, 3)]
    buf[0x4D0:0x4F0] = b.mk_map(m2, *M_DATE_PAIR)
    for d in (1, 2, 3):
        s.date((2, 0), pack_date(2024, d, d)); s.qword((2, 1, 0), 20 + d * 2 - 1); s.qword((2, 1, 1), 20 + d * 2)
    s.qword((2, 2), 3)

    # [3]..[12]
    h3 = bytearray(0x58)
    h3[0:0x20] = b.mk_map([(b"\x81" * 20, struct.pack("<Q", 301))], *M_ADDR_UNIT)
    h3[0x20:0x40] = b.mk_map([(struct.pack("<Q", 302), struct.pack("<Q", 303))], *M_U64_UNIT)
    h3[0x40:0x58] = b.mk_addr_set([b"\x82" * 20])
    buf[0x4F0:0x510] = b.mk_map([(struct.pack("<Q", 3), bytes(h3))], *M_HOLDINGS)
    s.qword((3, 0), 3); s.put((3, 1, 0, 0), b"\x81" * 20); s.unit((3, 1, 0, 1), 301); s.qword((3, 1, 0, 2), 1)
    s.qword((3, 1, 1, 0), 302); s.unit((3, 1, 1, 1), 303); s.qword((3, 1, 1, 2), 1)
    s.put((3, 1, 2, 0), b"\x82" * 20); s.qword((3, 1, 2, 1), 1); s.qword((3, 2), 1)

    buf[0x510:0x530] = b.mk_map([(struct.pack("<Q", 40), struct.pack("<Q", 400))], *M_U64_UNIT)
    s.qword((4, 0), 40); s.unit((4, 1), 400); s.qword((4, 2), 1)
    buf[0x530:0x550] = b.mk_map([(struct.pack("<Q", 50), struct.pack("<Q", 500))], *M_U64_UNIT)
    s.qword((5, 0), 50); s.unit((5, 1), 500); s.qword((5, 2), 1)

    struct.pack_into("<IIQ", buf, 0x0, 1, 0xDEADBEEF, 6666)
    s.qword((6, 0), 6666); s.qword((6, 1), 1)

    buf[0x5C8:0x5E0] = b.mk_addr_set([b"\x91" * 20, b"\x92" * 20, b"\x93" * 20], multi_node=True)
    s.put((7, 0), b"\x91" * 20 + b"\x92" * 20 + b"\x93" * 20); s.qword((7, 1), 3)

    inner8 = b.mk_map([(struct.pack("<Q", 81), struct.pack("<Q", 801))], *M_U64_UNIT)
    buf[0x550:0x570] = b.mk_map([(b"\xA1" * 20, inner8)], *M_ADDR_INNER)
    s.put((8, 0), b"\xA1" * 20); s.qword((8, 1, 0), 81); s.unit((8, 1, 1), 801); s.qword((8, 1, 2), 1); s.qword((8, 2), 1)

    c9 = make_clock(2000, 60, 86399, 0x12345678, flags=0xF)
    struct.pack_into("<Q", buf, 0x5B0, 9999); buf[0x5B8:0x5C4] = c9; buf[0x5C4:0x5C8] = b"\xca\xfe\xba\xbe"
    s.qword((9, 0), 9999); s.clock((9, 1), c9)

    struct.pack_into("<QQ", buf, 0x5E0, 1001, 1002)
    s.qword((10, 0, 0), 1002); s.qword((10, 0, 1), 1001); s.qword((10, 1), 1)

    buf[0x570:0x590] = b.mk_map([(struct.pack("<Q", 110), b"\xB1" * 20 + b"\x7F")], *M_U64_AB)
    s.qword((11, 0), 110); s.put((11, 1, 0), b"\xB1" * 20); s.put((11, 1, 1), b"\x7F"); s.qword((11, 2), 1)

    buf[0x590:0x5B0] = b.mk_map([(b"\xC1" * 20, b.mk_u64_set([120, 121]))], *M_ADDR_U64SET)
    s.put((12, 0), b"\xC1" * 20); s.qword((12, 1, 0), 120); s.qword((12, 1, 0), 121); s.qword((12, 1, 1), 2); s.qword((12, 2), 1)

    # [13] soh (+0x3b8, 0x118 B)
    soh = bytearray(0x118)
    sr0 = bytearray(0xC0)
    sr0[0:0x90] = mk_deploy_spec_record((13, 0, 1, 0), 1)
    sr0[0x90:0xA8] = b.mk_string("soh0s")
    struct.pack_into("<Q", sr0, 0xA8, 0x4000000000000000); struct.pack_into("<Q", sr0, 0xB8, 1300)
    soh[0:0x48] = b.mk_table([bytes(sr0)])
    s.qword((13, 0, 0), 1300); s.qword((13, 0, 1, 1), 0x4000000000000000); s.string((13, 0, 1, 2), "soh0s"); s.qword((13, 0, 2), 1)

    soh[0x48:0x90] = b.mk_table([struct.pack("<QQQ", 0x777, 1310, 1311)])
    s.qword((13, 1, 0), 1310); s.qword((13, 1, 1), 1311); s.qword((13, 1, 2), 1)

    sr2 = bytearray(0x60)
    sr2[0:0x18] = b.mk_string("soh2a"); sr2[0x18:0x30] = b.mk_string("soh2b")
    struct.pack_into("<Q", sr2, 0x30, 1321); sr2[0x38:0x50] = b.mk_u64_set([1322]); struct.pack_into("<Q", sr2, 0x58, 1320)
    soh[0x90:0xD8] = b.mk_table([bytes(sr2)])
    s.qword((13, 2, 0), 1320); s.string((13, 2, 1, 0), "soh2a"); s.string((13, 2, 1, 1), "soh2b")
    s.qword((13, 2, 1, 2), 1321); s.qword((13, 2, 1, 3, 0), 1322); s.qword((13, 2, 1, 3, 1), 1); s.qword((13, 2, 2), 1)

    soh[0xD8:0xF8] = b.mk_u64_deque([1330, 1331], cap=4, head=3)
    s.qword((13, 3, 0), 1330); s.qword((13, 3, 0), 1331); s.qword((13, 3, 1), 2)
    soh[0xF8:0x118] = b.mk_u64_deque([1340, 1341, 1342], cap=4, head=2)
    s.qword((13, 4, 0), 1340); s.qword((13, 4, 0), 1341); s.qword((13, 4, 0), 1342); s.qword((13, 4, 1), 3)

    buf[0x3B8:0x4D0] = soh
    return bytes(buf), b.heap, s.tree()


def verify_executed(xi):
    """Execute #115 0x3bca2d0 + 0x3bca370 on zero, ring, tree, and unread-gap invariance."""
    ret_z, tree_z, steps_z = execute_scl(xi, bytes(0x5F0))
    assert ret_z == 4 and len(tree_z) == 14 and count_leaves(tree_z) == 52, f"zero scl: ret={ret_z}"
    zero_digest = blake3(encode_reduction_tree(tree_z)).hex()
    assert zero_digest == ZERO_SCL_BLAKE3, f"zero scl digest {zero_digest} != {ZERO_SCL_BLAKE3}"

    buf_r, heap_r, spec_r = build_populated_scl(tree_maps=False)
    ret_r, tree_r, steps_r = execute_scl(xi, buf_r, heap_r)
    assert ret_r == 4 and tree_r == spec_r and count_leaves(tree_r) == 236, "populated ring mismatch"
    pop_digest = blake3(encode_reduction_tree(tree_r)).hex()
    assert pop_digest == POP_SCL_BLAKE3, f"populated scl digest {pop_digest} != {POP_SCL_BLAKE3}"

    buf_t, heap_t, spec_t = build_populated_scl(tree_maps=True)
    ret_t, tree_t, steps_t = execute_scl(xi, buf_t, heap_t)
    assert ret_t == 4 and tree_t == spec_t == spec_r, "populated tree mismatch"

    # Unread gaps: upper option tag dword (+4..+8), [0.4] bool tail pad, [0.11] bool tail pad,
    # [9] clock low flag nibble & tail pad (+0x5c4..+0x5c8).
    mut = bytearray(buf_r)
    mut[4:8] = b"\x55" * 4
    mut[0x10 + 0x359:0x10 + 0x360] = b"\x66" * 7
    mut[0x10 + 0x48 + 0x1D3:0x10 + 0x48 + 0x1D8] = b"\x77" * 5
    mut[0x5B8] ^= 0x0F
    mut[0x5C4:0x5C8] = b"\x88" * 4
    ret_u, tree_u, _ = execute_scl(xi, bytes(mut), heap_r)
    assert ret_u == 4 and tree_u == spec_r, "unread gap invariance failed"

    return steps_z, steps_r, steps_t


def check_rust_implementation(scl_src, locus_src, root_src, test_src):
    """Bind locus_scl.rs constants/tables/maps, locus.rs child-2 wiring, and full 32-byte zero+populated scl roots."""
    fails = []

    def expect(cond, msg):
        if not cond:
            fails.append(msg)

    def const_int(name):
        m = re.search(rf"const {name}: (?:usize|u64) = (0x[0-9a-fA-F]+|\d+);", scl_src)
        return int(m.group(1), 0) if m else None

    want_ints = {
        "SCL": 0x80, "SCL_LEN": 0x5F0,
        "META": 0x10, "META_LEN": 0x360, "USER_STATES": 0x370,
        "DAILY_VOLUMES": 0x4D0, "TOKEN_HOLDINGS": 0x4F0,
        "TOKEN_UNITS_A": 0x510, "TOKEN_UNITS_B": 0x530,
        "OPT_WORD": 0x0, "ADDR_SET": 0x5C8, "USER_TOKEN_UNITS": 0x550,
        "CLOCK_PAIR": 0x5B0, "OPT_NONZERO_PAIR": 0x5E0,
        "TOKEN_ADDR_BYTE": 0x570, "USER_U64_SETS": 0x590,
        "SOH": 0x3B8, "SOH_LEN": 0x118,
        "META_PAIR_VEC": 0x0, "META_TOKEN_VEC": 0x18,
        "META_BYTES16_MAP": 0x268, "META_U64_VEC": 0x30, "META_FLAG": 0x358,
        "META_UNIT_MAP": 0x288, "META_U64_SET_A": 0x328,
        "META_STR_ADDR_MAP": 0x2A8, "META_CLOCK_MAP": 0x2C8,
        "META_U64_SET_B": 0x340, "META_ENUM2_MAP": 0x2E8,
        "META_DEPLOY": 0x48, "META_DEPLOY_LEN": 0x1D8,
        "META_STATS_MAP": 0x308, "META_ADDR_STR_TABLE": 0x220,
        "DEPLOY_WRAPPER": 0x120, "DEPLOY_ADDR_REC_MAP": 0x140,
        "DEPLOY_U64_SET": 0x1B8, "DEPLOY_TABLE_A": 0x0, "DEPLOY_TABLE_B": 0x48,
        "DEPLOY_TABLE_C": 0x90, "DEPLOY_TABLE_D": 0xD8,
        "SOH_TABLE_A": 0x0, "SOH_TABLE_B": 0x48, "SOH_TABLE_C": 0x90,
        "SOH_DEQUE_A": 0xD8, "SOH_DEQUE_B": 0xF8,
        "PAIR_CLOCK_STRIDE": 0x20, "TOKEN_INFO_STRIDE": 0x158,
        "U64_VEC_STRIDE": 0x8, "STR_VEC_STRIDE": 0x18,
        "U64_SET_PARENT": 0x0, "U64_SET_KEYS": 0x8,
        "U64_SET_PARENT_IDX": 0x60, "U64_SET_LEN": 0x62, "U64_SET_EDGES": 0x68,
    }
    for name, want in want_ints.items():
        got = const_int(name)
        expect(got == want, f"{name}: {got} != {want:#x}")

    expect("const NICHE_NONE: u64 = 1 << 63;" in scl_src, "NICHE_NONE")
    expect("const DEPLOY_BOOLS: [(u64, usize); 3] = [(3, 0x1d0), (6, 0x1d1), (13, 0x1d2)];" in scl_src, "DEPLOY_BOOLS")
    for idx, off in ((0, "0x160"), (1, "0x168"), (2, "0x170"), (4, "0x178"), (5, "0x180"),
                     (7, "0x188"), (8, "0x190"), (9, "0x198"), (10, "0x1a0"), (11, "0x1a8"), (12, "0x1b0")):
        expect(f"({idx}, {off})" in scl_src, f"DEPLOY_WORDS ({idx}, {off})")

    want_tables = {
        "TBL_USER_STATES": (0x70, 0x58, 20, 0x0, 0x50),
        "TBL_ADDR_STR": (0x38, 0x20, 20, 0x0, 0x18),
        "TBL_U64_U64": (0x18, 0x8, 8, 0x10, 8),
        "TBL_DEPLOY_C": (0xA0, 0x98, 8, 0x0, 0x90),
        "TBL_DEPLOY_D": (0x78, 0x70, 8, 0x0, 0x68),
        "TBL_SOH_A": (0xC0, 0xB8, 8, 0x0, 0xB0),
        "TBL_SOH_C": (0x60, 0x58, 8, 0x0, 0x50),
    }
    for name, want in want_tables.items():
        m = re.search(
            rf"const {name}: Table = Table \{{\s*stride: (\w+),\s*key_off: (\w+),\s*"
            rf"key_len: (\w+),\s*val_off: (\w+),\s*val_len: (\w+),?\s*\}};",
            scl_src,
        )
        got = tuple(int(x, 0) for x in m.groups()) if m else None
        expect(got == want, f"{name}: {got} != {want}")

    want_maps = {
        "MAP_DATE_PAIR": M_DATE_PAIR, "MAP_HOLDINGS": M_HOLDINGS,
        "MAP_ADDR_UNIT": M_ADDR_UNIT, "MAP_U64_UNIT": M_U64_UNIT,
        "MAP_ADDR_INNER_UNIT": M_ADDR_INNER, "MAP_U64_ADDR_BYTE": M_U64_AB,
        "MAP_ADDR_U64_SET": M_ADDR_U64SET, "MAP_U64_TRIPLE_UNIT": M_U64_TRIPLE,
        "MAP_BYTES16_U64": M_BYTES16, "MAP_STR_ADDR": M_STR_ADDR,
        "MAP_U64_CLOCK": M_U64_CLOCK, "MAP_U64_ENUM2": M_U64_ENUM2,
        "MAP_STR_OUTCOME": M_STR_OUTCOME, "MAP_STR_ENUM7": M_STR_ENUM7,
        "MAP_ADDR_DEPLOY": M_ADDR_DEPLOY, "MAP_ENUM5_SET": M_ENUM5_SET,
        "MAP_U64_STATS": M_U64_STATS, "MAP_DATE_UNIT": M_DATE_UNIT,
        "MAP_DATE_STATS_ROW": M_DATE_SROW,
    }
    for name, want in want_maps.items():
        m = re.search(
            rf"const {name}: Map = Map \{{\s*stride: (\w+),\s*key: (\w+),\s*offset: (\w+),\s*"
            rf"slots: \((\w+), (\w+), (\w+), (\w+), (\w+), (\w+)\),?\s*\}};",
            scl_src,
        )
        got = tuple(int(x, 0) for x in m.groups()) if m else None
        expect(got == want, f"{name}: {got} != {want}")

    expect(bool(re.search(r"^\s*children\[2\] = locus_scl::subtree\(", locus_src, re.M)), "locus.rs children[2] wiring")
    expect(bool(re.search(r"^mod locus_scl;$", root_src, re.M)), "checkpoint_root.rs mod locus_scl")
    zero_pat = r",\s*".join(f"0x{ZERO_SCL_BLAKE3[i:i + 2]}" for i in range(0, 64, 2))
    pop_pat = r",\s*".join(f"0x{POP_SCL_BLAKE3[i:i + 2]}" for i in range(0, 64, 2))
    expect(bool(re.search(zero_pat, test_src)), "tests/checkpoint_locus_scl.rs zero-scl 32-byte BLAKE3 root")
    expect(bool(re.search(pop_pat, test_src)), "tests/checkpoint_locus_scl.rs populated-scl 32-byte BLAKE3 root")
    return fails


def run_mutation_controls(xi, rel, scl_src, locus_src, root_src, test_src):
    """Apply 43 non-vacuous mutation controls (12 relocation, 14 executed ELF, 17 Rust)."""
    # 1) 12 relocation rebinding controls.
    rel_targets = [
        ("top-level scl visit", 0x64793D0 + 24),
        ("[0] SpotMeta visit", 0x6475958 + 24),
        ("[0.1] token_info visit", 0x647A628 + 24),
        ("[0.11] deploy struct visit", 0x6478440 + 24),
        ("[0.11.14] niche enum visit", 0x6488408 + 24),
        ("[0.12] stats map visit", 0x6478468 + 24),
        ("[1] user_states table visit", 0x6475980 + 24),
        ("[2] daily volumes map visit", 0x64759A8 + 24),
        ("[3] token holdings map visit", 0x64759D0 + 24),
        ("[7] Address set visit", 0x6475A48 + 24),
        ("[10] reversed niche option visit", 0x6475A98 + 24),
        ("[13] soh visit", 0x6475B10 + 24),
    ]
    for label, slot in rel_targets:
        mut_rel = dict(rel)
        mut_rel[slot] = rel[slot] + 0x10
        assert check_binary_static(xi, mut_rel), f"relocation control missed: {label}"

    # 2) 14 executed #115 ELF byte-mutation controls.
    buf_r, heap_r, spec_r = build_populated_scl(tree_maps=False)
    buf_t, heap_t, spec_t = build_populated_scl(tree_maps=True)

    elf_mutations = [
        # (label, va, old_b, new_b, use_tree, want_ret)
        ("scl create child len 14->13", 0x3BCA34C, 0x0E, 0x0D, False, 3),
        ("scl visit arity check 14->13", 0x3BCA50C, 0x0E, 0x0D, False, 3),
        ("[0.0] array2 len 2->1", 0x46F481A, 0x02, 0x01, False, 4),
        ("[0.1] token_info opt0 off 0x142->0x141", 0x3D1D484, 0x42, 0x41, False, 4),
        ("[0.4] SpotMeta bool off 0x358->0x359", 0x3D1CB27, 0x58, 0x59, False, 4),
        ("[0.11] deploy word0 off 0x160->0x168", 0x3B84384, 0x60, 0x68, False, 4),
        ("[0.11.14] niche enum arm1 tag 1->5", 0x43D9EBE, 0x01, 0x05, False, 4),
        ("[1] user_states key off 0x58->0x50", 0x46A2E0A, 0x58, 0x50, False, 4),
        ("[2] ring map val off 0x8->0x0", 0x3C652D5, 0x08, 0x00, False, 4),
        ("[2] tree iter keys off 0xb8->0xb0", 0x37C4E57, 0xB8, 0xB0, True, 4),
        ("[6] Option<u64> payload off 0x8->0x0", 0x4513DFF, 0x08, 0x00, False, 4),
        ("[9] clock pair off 0x5b0->0x5b8", 0x3BCA466, 0xB0, 0xB8, False, 4),
        ("[10] reversed opt10 [0] off 0x8->0x0", 0x430617A, 0x08, 0x00, False, 4),
        ("[13] soh deque_a off 0xd8->0xf8", 0x3BCD19B, 0xD8, 0xF8, False, 4),
    ]
    for label, va, old_b, new_b, use_tree, want_ret in elf_mutations:
        actual = xi.blob[xi.offset(va)]
        assert actual == old_b, f"{label}: byte at {va:#x} is {actual:#x}, expected {old_b:#x}"
        buf = buf_t if use_tree else buf_r
        hp = heap_t if use_tree else heap_r
        spec = spec_t if use_tree else spec_r
        ret, tree, _ = execute_scl(xi, buf, hp, patches={va: new_b})
        if want_ret == 4:
            assert ret == 4 and tree != spec, f"ELF control missed: {label}"
        else:
            assert ret == want_ret and tree is None, f"ELF arity control missed: {label}"

    # 3) 17 Rust source mutation controls.
    rust_mutations = [
        ("SCL offset", "scl", "const SCL: usize = 0x80;", "const SCL: usize = 0x88;"),
        ("SCL_LEN", "scl", "const SCL_LEN: usize = 0x5f0;", "const SCL_LEN: usize = 0x5e8;"),
        ("META_LEN", "scl", "const META_LEN: usize = 0x360;", "const META_LEN: usize = 0x358;"),
        ("TOKEN_INFO_STRIDE", "scl", "const TOKEN_INFO_STRIDE: usize = 0x158;", "const TOKEN_INFO_STRIDE: usize = 0x150;"),
        ("NICHE_NONE", "scl", "const NICHE_NONE: u64 = 1 << 63;", "const NICHE_NONE: u64 = 1 << 62;"),
        ("U64_SET_LEN", "scl", "const U64_SET_LEN: usize = 0x62;", "const U64_SET_LEN: usize = 0x64;"),
        ("DEPLOY_BOOLS", "scl", "[(3, 0x1d0), (6, 0x1d1), (13, 0x1d2)]", "[(3, 0x1d0), (6, 0x1d2), (13, 0x1d1)]"),
        ("TBL_USER_STATES", "scl", "stride: 0x70, key_off: 0x58", "stride: 0x70, key_off: 0x50"),
        ("TBL_U64_U64", "scl", "key_off: 0x8, key_len: 8, val_off: 0x10", "key_off: 0x0, key_len: 8, val_off: 0x10"),
        ("MAP_STR_OUTCOME", "scl", "(0x580, 0x588, 0x0, 0x80, 0x692, 0x698)", "(0x580, 0x588, 0x0, 0x80, 0x690, 0x698)"),
        ("MAP_U64_STATS", "scl", "(0x6e0, 0x6e8, 0x0, 0xa0, 0x742, 0x748)", "(0x6e0, 0x6e8, 0x0, 0x98, 0x742, 0x748)"),
        ("locus.rs child 2", "locus", "children[2] = locus_scl::subtree(", "children[2] = None; // "),
        ("checkpoint_root mod", "root", "mod locus_scl;", "// mod locus_scl;"),
        ("zero-scl BLAKE3 head byte", "test", "0x27, 0xde, 0xc2, 0x7b", "0x00, 0xde, 0xc2, 0x7b"),
        ("zero-scl BLAKE3 tail byte", "test", "0xf1, 0x01, 0x9c, 0x57", "0xf1, 0x01, 0x9c, 0x00"),
        ("populated-scl BLAKE3 head byte", "test", "0x18, 0x78, 0x27, 0x26", "0x00, 0x78, 0x27, 0x26"),
        ("populated-scl BLAKE3 tail byte", "test", "0x00, 0x75, 0x57, 0x07", "0x00, 0x75, 0x57, 0x00"),
    ]
    for label, which, old, new in rust_mutations:
        srcs = {"scl": scl_src, "locus": locus_src, "root": root_src, "test": test_src}
        assert old in srcs[which], f"Rust control needle missing: {label}"
        srcs[which] = srcs[which].replace(old, new, 1)
        assert check_rust_implementation(srcs["scl"], srcs["locus"], srcs["root"], srcs["test"]), f"Rust control missed: {label}"

    return len(rel_targets), len(elf_mutations), len(rust_mutations)


def main():
    parser = argparse.ArgumentParser(description="Verify compact Locus child 2 (scl) against node #115.")
    parser.add_argument("--check", action="store_true", help="Run all static, executed, and mutation checks (default).")
    parser.add_argument("--cargo", action="store_true", help="Also run cargo +1.95.0 hl-node checkpoint tests.")
    args = parser.parse_args()

    blob = X.BINARY.read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    assert len(blob) == TARGET_SIZE and digest == TARGET_SHA, f"target mismatch: {len(blob)} {digest}"
    print(f"PASS: authenticated node #115 ({len(blob)} bytes, SHA-256 {digest})")

    row = check_upstream_captures()
    print(
        f"PASS: captures.tsv row 0.2 -> key={row['key']} offset={row['compact_offset']} "
        f"desc={row['descriptor']} visit={row['visit']} create={row['create']}"
    )

    xi = X.Image(blob)
    rel = xi.relative()
    static_fails = check_binary_static(xi, rel)
    assert not static_fails, f"static binary check failed: {static_fails}"
    print(
        f"PASS: static #115 checks ({len(FDE_RANGES)} exact FDEs, {len(DESCRIPTORS)} descriptors, "
        "2 option tag tuples, clock thunk 0x3d5e950 -> 0x141b1e0, 5-arm table 0x7b1ea8, 7-arm table 0x7d040c)"
    )

    steps_z, steps_r, steps_t = verify_executed(xi)
    print(
        f"PASS: executed full #115 scl graph end-to-end (0x3bca2d0 + 0x3bca370, all 14 children, all 21 maps, all 9 tables): "
        f"zero ({steps_z} steps, 52 leaves, BLAKE3 {ZERO_SCL_BLAKE3}), "
        f"populated rings ({steps_r} steps, 236 leaves, BLAKE3 {POP_SCL_BLAKE3}), "
        f"populated trees ({steps_t} steps, 19 unique iterators), and unread-gap invariance"
    )

    scl_src = RUST_SCL.read_text()
    locus_src = RUST_LOCUS.read_text()
    root_src = RUST_ROOT.read_text()
    test_src = RUST_TEST.read_text()
    rust_fails = check_rust_implementation(scl_src, locus_src, root_src, test_src)
    assert not rust_fails, f"Rust binding check failed: {rust_fails}"
    print("PASS: Rust implementation constants, 7 table layouts, 19 map slot tuples, locus.rs child-2 wiring, and zero+populated scl BLAKE3 roots match #115")

    n_rel, n_elf, n_rust = run_mutation_controls(xi, rel, scl_src, locus_src, root_src, test_src)
    total = n_rel + n_elf + n_rust
    print(f"PASS: mutation controls rejected {total}/{total} ({n_rel} relocation, {n_elf} executed ELF, {n_rust} Rust source)")

    if args.cargo:
        subprocess.run(
            ["cargo", "+1.95.0", "test", "--offline", "--locked",
             "--manifest-path", "src/hl-node/Cargo.toml", "--lib", "checkpoint_root::locus_scl"],
            cwd=ROOT, check=True,
        )
        subprocess.run(
            ["cargo", "+1.95.0", "test", "--offline", "--locked",
             "--manifest-path", "src/hl-node/Cargo.toml",
             "--test", "checkpoint_locus", "--test", "checkpoint_locus_scl",
             "--test", "checkpoint_hyper_evm", "--test", "checkpoint_root"],
            cwd=ROOT, check=True,
        )
        print("PASS: cargo +1.95.0 offline-locked locus_scl, locus, hyper_evm, and checkpoint_root tests")


if __name__ == "__main__":
    main()
