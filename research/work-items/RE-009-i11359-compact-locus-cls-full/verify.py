#!/usr/bin/env python3
"""Bind the complete 19/19 hl-node reader of Locus child 1 (cls / Clearinghouse) to pinned node #115 bytes.

Static analysis and offline x86-64 interpretation only (Python stdlib plus
repo-local tools/x86_115.py; no third-party Python packages required):
- authenticates artifacts/node/115/hl-node (SHA-256), re-runs upstream
  RE-009-node115-locus-context-root-captures/verify.py, and binds captures.tsv
  row 0.1 (cls at Locus +0x7c0, 0x18 B, desc 0x64793a8, visit 0x43cfeb0 ->
  0x3d67690, create 0x43cfe60);
- verifies exact .eh_frame half-open [start, end) FDE bounds for all 247
  functions in the complete 19-field cls visit/create/iterator/helper graph,
  all 172 descriptors via R_X86_64_RELATIVE relocations (drop, size, align,
  visit, create), the option tag tuples (0x648e5d8, 0x648e5e8), the clock
  thunk 0x3d5e950 -> 0x64df5a0 -> 0x141b1e0, the 19-child row loop 0x4504270,
  and all three enum jump tables (16-arm 0x7d0268 for 0x44f3140, 8-arm
  0x7d01e0 for 0x44ec010, 4-arm 0x7d01a4 for 0x44e8940);
- executes #115 0x43cfe60 + 0x43cfeb0 -> 0x3d67690 -> 0x4504270 end-to-end in
  tools/x86_115.py across all 19/19 Clearinghouse row children (including the
  four newly closed nested fields [1] user_states, [2] oracle, [9] halted_assets,
  and [17] moh across both niche arms), all 5 indexed tables, all 13 map
  layouts (wrapped rings AND all unique tree iterators including height-1
  3-node B-trees), all 3 Vecs, all sets, all Options (tagged and niche),
  all enums (including two-level flattened 0x44f3140 + 0x44ec010), and all
  fixed arrays ([unit; 2] and [0x20B; 3]):
    * empty cls fixture (1 leaf, exact BLAKE3 reduction root
      2ee2904bf029cbb4968dde848cb0d03189a1ecee84ff664a6f08b0581bf27f5c);
    * populated 3-row ring fixture (261 leaves, exact BLAKE3 reduction root
      2ec283dff326a2459966a892fe27b0b7e320fc739c5579b86c1b4b1e66dfa469);
    * populated 3-row tree fixture (261 leaves, byte-identical to ring);
    * unread-gap invariance executed natively on #115 (gap=0xa5 identical);
- binds every offset, length, Table geometry, Map slot tuple, and wiring in
  src/hl-node/src/checkpoint_root/{locus_cls.rs,locus_cls_fields.rs,locus.rs},
  checkpoint_root.rs, and all 32 bytes of both pinned empty and populated
  cls BLAKE3 roots in tests/checkpoint_locus_cls.rs;
- rejects 47/47 non-vacuous mutation controls (12 relocation, 15 executed ELF,
  20 Rust source).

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
from pathlib import Path

if not __debug__:
    raise SystemExit("assertions required")

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

BINARY = ROOT / "artifacts/node/115/hl-node"
BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BINARY_SIZE = 105_896_032

CAPTURES_PACKET = ROOT / "research/work-items/RE-009-node115-locus-context-root-captures"
CAPTURES_TSV = CAPTURES_PACKET / "captures.tsv"

RUST_CLS = ROOT / "src/hl-node/src/checkpoint_root/locus_cls.rs"
RUST_FIELDS = ROOT / "src/hl-node/src/checkpoint_root/locus_cls_fields.rs"
RUST_LOCUS = ROOT / "src/hl-node/src/checkpoint_root/locus.rs"
RUST_ROOT = ROOT / "src/hl-node/src/checkpoint_root.rs"
RUST_TEST = ROOT / "src/hl-node/tests/checkpoint_locus_cls.rs"

H = X.HEAP_BASE
NICHE_NONE = 1 << 63
UNCREATED = NICHE_NONE + 1
ALLOC_SLOT = 0x64DF480
FREE_SLOT = 0x64DF4A0
OOM_SLOT = 0x64DF498
MEMCPY_SLOT = 0x64DF508
GROW_SLOT = 0x64E4D40
CLOCK_SLOT = 0x64DF5A0
DROP_FN = 0x41C70D0

EMPTY_CLS_BLAKE3 = "2ee2904bf029cbb4968dde848cb0d03189a1ecee84ff664a6f08b0581bf27f5c"
POP_CLS_BLAKE3 = "2ec283dff326a2459966a892fe27b0b7e320fc739c5579b86c1b4b1e66dfa469"

# Exact half-open [start, end) .eh_frame FDE ranges (247 functions).
FDE_RANGES = {
    0x14193f0: 0x1419618, 0x1419620: 0x14196cb, 0x14196d0: 0x14198f8,
    0x1419900: 0x14199ac, 0x14199b0: 0x1419a59, 0x1419d40: 0x1419deb,
    0x141a020: 0x141a248, 0x141a8c0: 0x141a9f7,
    0x141b1e0: 0x141b3a3, 0x141b3b0: 0x141b3b6, 0x141b3c0: 0x141b469,
    0x141b470: 0x141b516, 0x141b600: 0x141b606, 0x141b610: 0x141b633,
    0x141b700: 0x141b7ab, 0x141b9b0: 0x141ba72, 0x141bdb0: 0x141beb9,
    0x14bbf10: 0x14bc0da, 0x150d540: 0x150d546, 0x150d550: 0x150d556,
    0x156f390: 0x156f396, 0x156f3a0: 0x156f3a6, 0x15b48f0: 0x15b4941,
    0x15b4950: 0x15b49d6, 0x15d14f0: 0x15d153d, 0x15d1540: 0x15d164e,
    0x1603eb0: 0x1603eb6, 0x1603ec0: 0x1603ec6, 0x35c3150: 0x35c319d,
    0x35c4070: 0x35c40c1, 0x364c5b0: 0x364c605, 0x364c610: 0x364c6ce,
    0x364ca10: 0x364ca65, 0x364ca70: 0x364cb48, 0x364cb50: 0x364cb9d,
    0x364cc10: 0x364cc75, 0x364cf50: 0x364cfa1, 0x364cfb0: 0x364d03d,
    0x37b9d20: 0x37b9d25, 0x37ba370: 0x37ba3d5, 0x37baab0: 0x37bab0e,
    0x37c29d0: 0x37c2a1d, 0x37c3750: 0x37c3960, 0x37c3960: 0x37c3b7a,
    0x37c4c80: 0x37c4ea4, 0x37c5ba0: 0x37c5dc4, 0x37c6000: 0x37c621b,
    0x37c6220: 0x37c6448, 0x37c6590: 0x37c67b9, 0x37c8340: 0x37c8557,
    0x37c9030: 0x37c9254, 0x37c9260: 0x37c9488, 0x37ca280: 0x37ca490,
    0x37cd760: 0x37cd984, 0x37cd990: 0x37cdba6, 0x37ce450: 0x37ce67a,
    0x3896d10: 0x3896d75, 0x3916040: 0x3916046, 0x3916050: 0x3916056,
    0x39186f0: 0x3918762, 0x3918770: 0x3918946, 0x391b950: 0x391b9a1,
    0x391b9b0: 0x391ba3d, 0x391ba40: 0x391ba91, 0x391baa0: 0x391bb26,
    0x392b5a0: 0x392b5f1, 0x392b600: 0x392b68d, 0x3b83430: 0x3b83489,
    0x3b83660: 0x3b836b1, 0x3b84b10: 0x3b84b74, 0x3b84b90: 0x3b84ce5,
    0x3b84cf0: 0x3b84cfc, 0x3bcc9c0: 0x3bcca09, 0x3c4d910: 0x3c4d961,
    0x3c4dd30: 0x3c4e0e7, 0x3c4f770: 0x3c4fb37, 0x3c50e00: 0x3c511b7,
    0x3c520c0: 0x3c52477, 0x3c53b00: 0x3c53eb7, 0x3c54640: 0x3c549f7,
    0x3c60970: 0x3c60d27, 0x3c610f0: 0x3c614a7, 0x3c623b0: 0x3c62767,
    0x3c62770: 0x3c62b27, 0x3c62b30: 0x3c62ee7, 0x3c650b0: 0x3c65467,
    0x3c65830: 0x3c65be7, 0x3c65bf0: 0x3c65fa7, 0x3c66af0: 0x3c66ea7,
    0x3c68540: 0x3c688f7, 0x3c69800: 0x3c69bb7, 0x3c69f80: 0x3c6a337,
    0x3c6aad0: 0x3c6ae75, 0x3c6b240: 0x3c6b5f7, 0x3c6cc80: 0x3c6d037,
    0x3d1c8f0: 0x3d1c949, 0x3d1c950: 0x3d1ca42, 0x3d1dbd0: 0x3d1dc19,
    0x3d1dc20: 0x3d1dd64, 0x3d263c0: 0x3d2641d, 0x3d2afa0: 0x3d2b08b,
    0x3d2ded0: 0x3d2dff6, 0x3d39ff0: 0x3d3a039, 0x3d3a040: 0x3d3a184,
    0x3d3ea50: 0x3d3ea9d, 0x3d3eaf0: 0x3d3eb78, 0x3d5e820: 0x3d5e94a,
    0x3d5e950: 0x3d5e956, 0x3d66de0: 0x3d66e2d, 0x3d67690: 0x3d67828,
    0x3d6af40: 0x3d6b0d2, 0x3d6b420: 0x3d6b5b2, 0x3f7a7f0: 0x3f7a83d,
    0x3f7a840: 0x3f7a8a5, 0x41ad060: 0x41ad066, 0x41ad070: 0x41ad3bf,
    0x41ad3c0: 0x41ad994, 0x41ad9a0: 0x41adc68, 0x41adc70: 0x41ade81,
    0x41ade90: 0x41ae279, 0x41ae280: 0x41ae3db, 0x41ae3e0: 0x41ae84f,
    0x41aed60: 0x41aee9a, 0x41af100: 0x41af2c1, 0x41b0210: 0x41b0666,
    0x41b0670: 0x41b0957, 0x41d6980: 0x41d698c, 0x41f8050: 0x41f8056,
    0x41f91c0: 0x41f9209, 0x41f92a0: 0x41f92e9, 0x41f92f0: 0x41f9434,
    0x41f9440: 0x41f9499, 0x41f94a0: 0x41f958b, 0x41f9590: 0x41f9660,
    0x41f9660: 0x41f96ad, 0x41f96b0: 0x41f9715, 0x41f9b20: 0x41f9b79,
    0x41f9b80: 0x41f9c6b, 0x43025f0: 0x43025f6, 0x4302e60: 0x4302e66,
    0x4302e70: 0x4302e76, 0x4303710: 0x4303716, 0x4303720: 0x4303726,
    0x4303b80: 0x4303b86, 0x4303b90: 0x4303bb3, 0x43056c0: 0x430570d,
    0x4305ca0: 0x4305ced, 0x4305cf0: 0x4305d3d, 0x4305d40: 0x4305da5,
    0x4306100: 0x4306165, 0x4307a30: 0x4307a85, 0x4307a90: 0x4307b66,
    0x43084d0: 0x43084d6, 0x43084e0: 0x43084e6, 0x430a220: 0x430a285,
    0x43204c0: 0x4320511, 0x4320520: 0x4320525, 0x4325510: 0x4325559,
    0x4325560: 0x43255e3, 0x43cfe60: 0x43cfead, 0x43cfeb0: 0x43cfeb5,
    0x43d0ca0: 0x43d0ca6, 0x43d0cb0: 0x43d0cb6, 0x43d1030: 0x43d10ec,
    0x43d1400: 0x43d1449, 0x43d1610: 0x43d165d, 0x43d1660: 0x43d1665,
    0x43d2990: 0x43d29e1, 0x43d3430: 0x43d347d, 0x43d4070: 0x43d40c9,
    0x43d9db0: 0x43d9df9, 0x43d9e00: 0x43d9e83, 0x44e6660: 0x44e66b9,
    0x44e66c0: 0x44e67ab, 0x44e7500: 0x44e755d, 0x44e7560: 0x44e7671,
    0x44e7680: 0x44e7700, 0x44e7700: 0x44e78db, 0x44e7ec0: 0x44e7ec6,
    0x44e7ed0: 0x44e7ed6, 0x44e8080: 0x44e80cd, 0x44e80d0: 0x44e8135,
    0x44e88d0: 0x44e8935, 0x44e8940: 0x44e8ade, 0x44e9dc0: 0x44e9e25,
    0x44e9e30: 0x44e9e85, 0x44e9f90: 0x44e9fdd, 0x44e9fe0: 0x44ea03d,
    0x44ec010: 0x44ec30a, 0x44ec8f0: 0x44ec9e2, 0x44f30f0: 0x44f313d,
    0x44f3140: 0x44f378f, 0x44f3c80: 0x44f3cff, 0x44f5dc0: 0x44f5e7e,
    0x44fd0f0: 0x44fd222, 0x44fe280: 0x44fe286, 0x4504270: 0x450479b,
    0x45047a0: 0x45047f9, 0x4504800: 0x45048f2, 0x4504900: 0x450494d,
    0x4504950: 0x45049b5, 0x4506f00: 0x4506f59, 0x4506f60: 0x450704b,
    0x45070a0: 0x45070ed, 0x450ed50: 0x450ed9d, 0x450f8a0: 0x450fc2c,
    0x4511e20: 0x4512200, 0x45127d0: 0x451281d, 0x4512870: 0x45128bd,
    0x4512910: 0x451295d, 0x4512a00: 0x4512a4d, 0x4512a50: 0x4512a9d,
    0x4512aa0: 0x4512aed, 0x4512b40: 0x4512b8d, 0x4512df0: 0x4512e6c,
    0x4513270: 0x45132e3, 0x4513370: 0x45133e2, 0x4513af0: 0x4513b62,
    0x45140f0: 0x4514166, 0x45142f0: 0x4514362, 0x45143f0: 0x4514462,
    0x4514470: 0x45144e5, 0x45146f0: 0x4514766, 0x4514cf0: 0x4514d66,
    0x457d470: 0x457d476, 0x457d480: 0x457d486, 0x459c710: 0x459c75d,
    0x459c7f0: 0x459c7f6, 0x459c900: 0x459c951, 0x459ca80: 0x459ca86,
    0x46a0fb0: 0x46a1001, 0x46a1830: 0x46a1abf, 0x46a2f50: 0x46a31df,
    0x46a43e0: 0x46a466f, 0x46a4e20: 0x46a50b8, 0x46a50c0: 0x46a534f,
    0x46f3220: 0x46f3226, 0x46f3230: 0x46f3236, 0x46f4510: 0x46f455d,
    0x46f4560: 0x46f4611, 0x46f4770: 0x46f47ea, 0x46f48f0: 0x46f496a,
    0x46f53f0: 0x46f543d, 0x46f5440: 0x46f548d, 0x46f5490: 0x46f54f5,
    0x47126a0: 0x4712705, 0x47192f0: 0x47192f5,
}

# Descriptor table: va -> (drop, size, align, visit, create) (172 descriptors).
DESCRIPTORS = {
    0x6400110: (0x0, 0x8, 8, 0x1603ec0, 0x1603eb0),
    0x6400138: (0x0, 0xc, 4, 0x15d1540, 0x15d14f0),
    0x64652c8: (0x0, 0x8, 8, 0x14199b0, 0x14196d0),
    0x6465430: (0x0, 0x10, 8, 0x46f4560, 0x46f4510),
    0x6467880: (0x36d8f90, 0x20, 8, 0x3c54640, 0x3c4d910),
    0x64678a8: (0x36e0f20, 0x20, 8, 0x3c68540, 0x3b83660),
    0x64678d0: (0x36e15f0, 0x38, 8, 0x41f96b0, 0x41f9660),
    0x64678f8: (0x36e0aa0, 0x20, 8, 0x4320520, 0x43204c0),
    0x6467938: (0x0, 0x1, 1, 0x41f9590, 0x41f91c0),
    0x6467960: (0x0, 0x8, 8, 0x3916050, 0x3916040),
    0x6467988: (0x0, 0x1, 1, 0x3d3a040, 0x3d39ff0),
    0x64679b0: (0x0, 0xc, 4, 0x3d5e950, 0x3d5e820),
    0x6467a00: (0x0, 0x8, 8, 0x3f7a840, 0x3f7a7f0),
    0x6467a40: (0x36d53e0, 0x20, 8, 0x3c6cc80, 0x3c4d910),
    0x6467a68: (0x0, 0x8, 8, 0x4513270, 0x4512910),
    0x6468f98: (0x0, 0x8, 8, 0x459ca80, 0x459c7f0),
    0x646a3f8: (0x0, 0x8, 8, 0x4303720, 0x4303710),
    0x646a920: (0x38efb10, 0x18, 8, 0x3d6b420, 0x3d66de0),
    0x646a948: (0x0, 0x8, 8, 0x4302e70, 0x4302e60),
    0x646aa78: (0x0, 0x8, 8, 0x14199b0, 0x14196d0),
    0x646aac8: (0x0, 0x8, 8, 0x3f7a840, 0x3f7a7f0),
    0x646e1b0: (0x38ecaf0, 0x20, 8, 0x3c520c0, 0x3c4d910),
    0x646e1d8: (0x0, 0x20, 8, 0x15b4950, 0x15b48f0),
    0x646efb8: (0x0, 0xc, 4, 0x3d5e950, 0x3d5e820),
    0x646f0d0: (0x38fd650, 0x98, 8, 0x364c610, 0x364c5b0),
    0x646f0f8: (0x38ef0b0, 0x40, 8, 0x3896d10, 0x37c29d0),
    0x646f120: (0x38ecaf0, 0x20, 8, 0x3c50e00, 0x3c4d910),
    0x646f148: (0x38ea720, 0x20, 8, 0x3c623b0, 0x3c4d910),
    0x646f170: (0x38ea720, 0x20, 8, 0x3c69800, 0x3c4d910),
    0x646f198: (0x38fd5a0, 0x20, 8, 0x4320520, 0x43204c0),
    0x646f1e8: (0x0, 0x8, 8, 0x46f5490, 0x46f5440),
    0x646f210: (0x0, 0x1, 1, 0x44fe280, 0x44e7ec0),
    0x646f238: (0x0, 0x10, 8, 0x45140f0, 0x45127d0),
    0x646f290: (0x38f6c70, 0x18, 8, 0x141b610, 0x141b600),
    0x646f2b8: (0x38f0650, 0x20, 8, 0x3c62770, 0x3c4d910),
    0x6473fd0: (0x0, 0x8, 8, 0x457d480, 0x457d470),
    0x6473ff8: (0x0, 0x8, 8, 0x14199b0, 0x14196d0),
    0x6474020: (0x0, 0x8, 8, 0x4302e70, 0x4302e60),
    0x6474048: (0x0, 0x8, 8, 0x3916050, 0x3916040),
    0x6474070: (0x0, 0x8, 8, 0x457d480, 0x457d470),
    0x64741c8: (0x0, 0x8, 8, 0x141b3c0, 0x141b3b0),
    0x64741f0: (0x0, 0x0, 1, 0x3b84cf0, 0x41ad060),
    0x64742b8: (0x0, 0x8, 8, 0x1419900, 0x14196d0),
    0x6474358: (0x0, 0xc, 4, 0x3d5e950, 0x3d5e820),
    0x6475a48: (0x3d13400, 0x18, 8, 0x4511e20, 0x450ed50),
    0x6476bc0: (0x0, 0x14, 1, 0x41f8050, 0x43025f0),
    0x6476c10: (0x0, 0x40, 8, 0x44ec8f0, 0x43d4070),
    0x6476da0: (0x0, 0x2, 1, 0x4513af0, 0x4512aa0),
    0x6476eb8: (0x0, 0x30, 8, 0x4506f60, 0x4506f00),
    0x6476f30: (0x0, 0x4, 4, 0x150d550, 0x150d540),
    0x6476f80: (0x0, 0x30, 8, 0x3d2afa0, 0x3b83430),
    0x64770c0: (0x0, 0x8, 8, 0x4306100, 0x4305ca0),
    0x6477160: (0x0, 0x10, 8, 0x364ca70, 0x364ca10),
    0x6477188: (0x3cf5660, 0x38, 8, 0x364cfb0, 0x364cf50),
    0x64779f8: (0x0, 0x8, 8, 0x46f5490, 0x46f5440),
    0x6477a98: (0x0, 0x20, 8, 0x391b9b0, 0x391b950),
    0x6477ac0: (0x0, 0x1, 1, 0x44f3140, 0x44f30f0),
    0x6477ca0: (0x0, 0x10, 8, 0x37ba370, 0x35c3150),
    0x6477cf0: (0x0, 0x10, 8, 0x37baab0, 0x35c3150),
    0x6477d18: (0x0, 0x28, 8, 0x41f9b80, 0x41f9b20),
    0x6477d90: (0x0, 0x20, 8, 0x15b4950, 0x15b48f0),
    0x6477de0: (0x3d09a70, 0x18, 8, 0x4303b90, 0x4303b80),
    0x6477f20: (0x0, 0x8, 8, 0x3f7a840, 0x3f7a7f0),
    0x6477f70: (0x0, 0x4, 4, 0x43d0cb0, 0x43d0ca0),
    0x6477f98: (0x3d0fd00, 0x40, 8, 0x392b600, 0x392b5a0),
    0x6477fc0: (0x0, 0x8, 8, 0x47126a0, 0x46f53f0),
    0x64780b0: (0x0, 0x18, 8, 0x364cc10, 0x364cb50),
    0x6478288: (0x3d139c0, 0x18, 8, 0x3d6af40, 0x3d66de0),
    0x64782b0: (0x3cf6740, 0x20, 8, 0x3c69f80, 0x3b83660),
    0x64787f8: (0x0, 0xc, 4, 0x4513370, 0x4512b40),
    0x64788e0: (0x0, 0x8, 8, 0x1603ec0, 0x1603eb0),
    0x6478e30: (0x0, 0x8, 8, 0x459ca80, 0x459c7f0),
    0x64793a8: (0x3d105e0, 0x18, 8, 0x43cfeb0, 0x43cfe60),
    0x6479600: (0x3d0fdd0, 0x28, 8, 0x430a220, 0x43056c0),
    0x6479628: (0x3d0f040, 0x20, 8, 0x37b9d20, 0x35c4070),
    0x6479f20: (0x0, 0x8, 8, 0x14199b0, 0x14196d0),
    0x647a010: (0x3d93110, 0x510, 8, 0x4504270, 0x43d1030),
    0x647a588: (0x3d91d10, 0x20, 8, 0x44f5dc0, 0x44e9e30),
    0x647a600: (0x0, 0x60, 8, 0x3d3eaf0, 0x3d3ea50),
    0x647acd8: (0x0, 0x20, 8, 0x391baa0, 0x391ba40),
    0x647ad78: (0x0, 0x8, 8, 0x4305d40, 0x4305cf0),
    0x647adf0: (0x0, 0x8, 8, 0x46f5490, 0x46f5440),
    0x6482788: (0x0, 0x10, 8, 0x45146f0, 0x45127d0),
    0x6482800: (0x0, 0x8, 8, 0x1419900, 0x14196d0),
    0x64828a0: (0x0, 0x1, 1, 0x1419d40, 0x14193f0),
    0x64828c8: (0x0, 0x8, 8, 0x14199b0, 0x14196d0),
    0x6482968: (0x0, 0x8, 8, 0x14199b0, 0x14196d0),
    0x6483a30: (0x0, 0x1, 1, 0x41f92f0, 0x41f92a0),
    0x6483a58: (0x0, 0x18, 8, 0x41f94a0, 0x41f9440),
    0x6483a80: (0x4231f10, 0x20, 8, 0x3c65bf0, 0x3c4d910),
    0x6483aa8: (0x0, 0x1, 1, 0x45143f0, 0x4512870),
    0x6483ad0: (0x0, 0x10, 8, 0x4514cf0, 0x45127d0),
    0x6483af8: (0x0, 0x1, 1, 0x45142f0, 0x4512870),
    0x6484ab0: (0x0, 0x4, 4, 0x43084e0, 0x43084d0),
    0x6484ad8: (0x0, 0x8, 8, 0x47126a0, 0x46f53f0),
    0x6484b28: (0x0, 0x0, 1, 0x41d6980, 0x41ad060),
    0x6484d08: (0x0, 0x8, 8, 0x14199b0, 0x14196d0),
    0x6484ee8: (0x42310f0, 0x20, 8, 0x3c4dd30, 0x3c4d910),
    0x6488138: (0x0, 0x8, 8, 0x14199b0, 0x14196d0),
    0x6488430: (0x44e1160, 0x18, 8, 0x141b610, 0x141b600),
    0x64884f8: (0x0, 0x1, 1, 0x1419d40, 0x14193f0),
    0x6488548: (0x0, 0x15, 1, 0x4514470, 0x4512a50),
    0x648c850: (0x0, 0xc, 4, 0x3d5e950, 0x3d5e820),
    0x648c8a0: (0x0, 0x8, 8, 0x1419900, 0x14196d0),
    0x648c958: (0x0, 0x1, 1, 0x44e8940, 0x43d1400),
    0x648ca20: (0x0, 0xc, 4, 0x4513370, 0x4512b40),
    0x648cb10: (0x0, 0x8, 8, 0x46f5490, 0x46f53f0),
    0x648cb38: (0x0, 0x8, 8, 0x14199b0, 0x14196d0),
    0x648cb88: (0x0, 0x8, 8, 0x141b3c0, 0x141b3b0),
    0x648cbb0: (0x0, 0x14, 1, 0x44e7ed0, 0x44e7ec0),
    0x648cbd8: (0x44df040, 0x20, 8, 0x3c610f0, 0x3b83660),
    0x648cc00: (0x44e4fc0, 0x20, 8, 0x47192f0, 0x459c900),
    0x648cc28: (0x44df0d0, 0x20, 8, 0x3c6b240, 0x3c4d910),
    0x648cc50: (0x0, 0x10, 8, 0x46f4560, 0x46f4510),
    0x648cc78: (0x44e4b40, 0x18, 8, 0x450f8a0, 0x45070a0),
    0x648cca0: (0x0, 0x30, 8, 0x44e7560, 0x44e7500),
    0x648ccc8: (0x44e2e80, 0x8, 8, 0x3b84b90, 0x3b84b10),
    0x648ccf0: (0x0, 0x28, 8, 0x44e66c0, 0x44e6660),
    0x648cd18: (0x44e5240, 0x48, 8, 0x4325560, 0x4325510),
    0x648cd40: (0x44e3970, 0x40, 8, 0x4512df0, 0x4512a00),
    0x648cd68: (0x44dd560, 0x48, 8, 0x46a2f50, 0x46a0fb0),
    0x648cd90: (0x0, 0x8, 8, 0x46f5490, 0x46f5440),
    0x648cde0: (0x0, 0x8, 8, 0x47126a0, 0x46f53f0),
    0x648cef0: (0x44deaf0, 0x20, 8, 0x3c4f770, 0x3c4d910),
    0x648cf18: (0x44dd2b0, 0x20, 8, 0x3c6aad0, 0x3c4d910),
    0x648cf40: (0x0, 0x1, 1, 0x3d1dc20, 0x3d1dbd0),
    0x648d128: (0x0, 0x10, 8, 0x44e88d0, 0x43d1610),
    0x648d448: (0x0, 0x8, 8, 0x3f7a840, 0x3f7a7f0),
    0x648d5d8: (0x0, 0x8, 8, 0x4306100, 0x4305ca0),
    0x648d600: (0x0, 0x10, 8, 0x4307a90, 0x4307a30),
    0x648d628: (0x0, 0x4, 4, 0x43d0cb0, 0x43d0ca0),
    0x648d650: (0x0, 0x18, 8, 0x44f3c80, 0x43d2990),
    0x648da88: (0x0, 0x1, 1, 0x44ec010, 0x43d1400),
    0x648dc18: (0x0, 0x1, 1, 0x1419620, 0x14193f0),
    0x648dc40: (0x44e1160, 0x18, 8, 0x4303b90, 0x4303b80),
    0x648dc68: (0x0, 0x1, 1, 0x3d1dc20, 0x3bcc9c0),
    0x648dcb8: (0x44dd9a0, 0x48, 8, 0x46a4e20, 0x46a0fb0),
    0x648dce0: (0x44e38e0, 0x18, 8, 0x4511e20, 0x450ed50),
    0x648dd08: (0x44defa0, 0x20, 8, 0x3c53b00, 0x3c4d910),
    0x648dd30: (0x44e4410, 0x48, 8, 0x43d9e00, 0x43d9db0),
    0x648dd58: (0x44e38e0, 0x18, 8, 0x43d1660, 0x43d1610),
    0x648dee8: (0x44e13c0, 0x60, 8, 0x3d1c950, 0x3d1c8f0),
    0x648df10: (0x44e28e0, 0xe8, 8, 0x44fd0f0, 0x44e7500),
    0x648df38: (0x44e2170, 0x1b0, 8, 0x3918770, 0x39186f0),
    0x648df60: (0x44ddc90, 0x20, 8, 0x3c650b0, 0x3b83660),
    0x648df88: (0x44e4740, 0x20, 8, 0x3c60970, 0x3c4d910),
    0x648dfb0: (0x0, 0x1, 1, 0x44fe280, 0x44e7ec0),
    0x648dfd8: (0x0, 0x8, 8, 0x46f3230, 0x46f3220),
    0x648e000: (0x44e0e10, 0x130, 8, 0x44e7700, 0x44e7680),
    0x648e028: (0x0, 0x10, 8, 0x46f4770, 0x459c710),
    0x648e050: (0x0, 0x10, 8, 0x46f48f0, 0x46f4510),
    0x648e078: (0x0, 0x4, 4, 0x43084e0, 0x43084d0),
    0x648e0a0: (0x44de350, 0x48, 8, 0x46a1830, 0x46a0fb0),
    0x648e1f0: (0x0, 0x8, 8, 0x14199b0, 0x14196d0),
    0x648e380: (0x0, 0x8, 8, 0x3916050, 0x3916040),
    0x648e538: (0x0, 0x14, 1, 0x41f8050, 0x43025f0),
    0x648e5f8: (0x4534040, 0x40, 8, 0x44e80d0, 0x44e8080),
    0x648e760: (0x0, 0x8, 8, 0x3f7a840, 0x3f7a7f0),
    0x648e7b0: (0x0, 0xc, 4, 0x3d5e950, 0x3d5e820),
    0x648e9b8: (0x0, 0x2, 1, 0x44e9fe0, 0x44e9f90),
    0x648eb70: (0x0, 0x8, 8, 0x46f5490, 0x46f5440),
    0x648ebe8: (0x0, 0x1, 1, 0x1419d40, 0x14193f0),
    0x648ec10: (0x0, 0x1, 1, 0x41f92f0, 0x41f92a0),
    0x648ee68: (0x0, 0x8, 8, 0x1419900, 0x14196d0),
    0x648f680: (0x0, 0x8, 8, 0x14199b0, 0x14196d0),
    0x648f6f8: (0x0, 0x14, 1, 0x41f8050, 0x43025f0),
    0x6493048: (0x0, 0x8, 8, 0x3916050, 0x3916040),
    0x6493110: (0x0, 0x38, 8, 0x4504800, 0x45047a0),
    0x64932a0: (0x0, 0x20, 8, 0x44e9dc0, 0x43d3430),
    0x6493408: (0x46edb30, 0x50, 8, 0x4504950, 0x4504900),
    0x6493480: (0x0, 0x8, 8, 0x46f5490, 0x46f5440),
    0x64934a8: (0x46ed2a0, 0x78, 8, 0x3d2ded0, 0x3d263c0),
}

GOT_SLOTS = (
    0x648e5d8, 0x648e5e0, 0x648e5e8, 0x648e5f0, 0x648e5f8,
    0x6493408, 0x64934a8, 0x64df480, 0x64df488, 0x64df490,
    0x64df498, 0x64df4a0, 0x64df4a8, 0x64df4b0, 0x64df4b8,
    0x64df4c0, 0x64df4c8, 0x64df4d0, 0x64df4f8, 0x64df508,
    0x64df530, 0x64df538, 0x64df550, 0x64df560, 0x64df5a0,
    0x64df5b0, 0x64df5c0, 0x64df5d0, 0x64df5f8, 0x64df600,
    0x64df830, 0x64e12d0, 0x64e12d8, 0x64e4d40,
)

LEAF_CREATES = (
    0x14193f0, 0x14196d0, 0x141a020, 0x141b3b0, 0x141b600,
    0x150d540, 0x156f390, 0x1603eb0, 0x3d5e820, 0x41ad060,
    0x43025f0, 0x4303710, 0x4303b80, 0x43084d0, 0x43d0ca0,
    0x44e7ec0, 0x459c7f0, 0x46f3220,
)

REAL_EXEC_FNS = set(FDE_RANGES) - set(LEAF_CREATES) - {DROP_FN}


def read_va(xi, va, n):
    off = xi.offset(va)
    return xi.blob[off:off + n]


# Minimal pure-stdlib BLAKE3 (official IV, G, 7-round permutation, Merkle tree).
_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
_MSG_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_CHUNK_START, _CHUNK_END, _PARENT, _ROOT = 1, 2, 4, 8


def _rotr32(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _g(s, a, b, c, d, mx, my):
    s[a] = (s[a] + s[b] + mx) & 0xFFFFFFFF
    s[d] = _rotr32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & 0xFFFFFFFF
    s[d] = _rotr32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr32(s[b] ^ s[c], 7)


def _compress(cv, block, counter, block_len, flags):
    m = list(struct.unpack("<16I", block))
    s = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        _IV[0], _IV[1], _IV[2], _IV[3],
        counter & 0xFFFFFFFF, (counter >> 32) & 0xFFFFFFFF, block_len, flags,
    ]
    for r in range(7):
        _g(s, 0, 4, 8, 12, m[0], m[1])
        _g(s, 1, 5, 9, 13, m[2], m[3])
        _g(s, 2, 6, 10, 14, m[4], m[5])
        _g(s, 3, 7, 11, 15, m[6], m[7])
        _g(s, 0, 5, 10, 15, m[8], m[9])
        _g(s, 1, 6, 11, 12, m[10], m[11])
        _g(s, 2, 7, 8, 13, m[12], m[13])
        _g(s, 3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[i] for i in _MSG_PERM]
    for i in range(8):
        s[i] ^= s[i + 8]
        s[i + 8] ^= cv[i]
    return s


def blake3(data: bytes) -> bytes:
    cv_stack = []
    pos = 0
    chunk_idx = 0
    n = len(data)
    while True:
        chunk = data[pos:pos + 1024]
        pos += len(chunk)
        is_last = pos >= n
        cv = list(_IV)
        if not chunk:
            fl = _CHUNK_START | _CHUNK_END | (_ROOT if is_last and not cv_stack else 0)
            out = _compress(cv, b"\x00" * 64, chunk_idx, 0, fl)
            if is_last and not cv_stack:
                return struct.pack("<8I", *out[:8])
            cv = out[:8]
        else:
            bpos = 0
            while bpos < len(chunk):
                blk = chunk[bpos:bpos + 64]
                fl = 0
                if bpos == 0:
                    fl |= _CHUNK_START
                if bpos + 64 >= len(chunk):
                    fl |= _CHUNK_END
                    if is_last and not cv_stack:
                        fl |= _ROOT
                out = _compress(cv, blk.ljust(64, b"\x00"), chunk_idx, len(blk), fl)
                if fl & _ROOT:
                    return struct.pack("<8I", *out[:8])
                cv = out[:8]
                bpos += 64
        chunk_idx += 1
        if is_last:
            while len(cv_stack) > 1:
                left = cv_stack.pop()
                cv = _compress(_IV, struct.pack("<8I8I", *left, *cv), 0, 64, _PARENT)[:8]
            left = cv_stack.pop()
            out = _compress(_IV, struct.pack("<8I8I", *left, *cv), 0, 64, _PARENT | _ROOT)
            return struct.pack("<8I", *out[:8])
        total = chunk_idx
        while (total & 1) == 0:
            left = cv_stack.pop()
            cv = _compress(_IV, struct.pack("<8I8I", *left, *cv), 0, 64, _PARENT)[:8]
            total >>= 1
        cv_stack.append(cv)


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
    """Re-run RE-009-node115-locus-context-root-captures/verify.py and bind row 0.1."""
    res = subprocess.run(
        [sys.executable, "-B", str(CAPTURES_PACKET / "verify.py")],
        cwd=ROOT, check=True, capture_output=True, text=True,
    )
    for line in res.stdout.splitlines():
        print(f"  [upstream] {line}")
    with CAPTURES_TSV.open(newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    row = next((r for r in rows if r["path"] == "0.1"), None)
    assert row is not None, "captures.tsv missing 0.1"
    assert row["key"] == "cls", row
    assert int(row["compact_offset"], 16) == 0x7C0, row
    assert int(row["descriptor"], 16) == 0x64793A8, row
    assert int(row["visit"], 16) == 0x43CFEB0, row
    assert int(row["create"], 16) == 0x43CFE60, row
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
    """Verify all 247 FDEs, 172 descriptors, option tuples, clock thunk, and 3 enum jump tables."""
    fails = []

    def expect(cond, msg):
        if not cond:
            fails.append(msg)

    for va, want_end in FDE_RANGES.items():
        s, e = xi.exact_fde(va)
        expect((s, e) == (va, want_end), f"FDE {va:#x}: [{s:#x}, {e:#x}) != [{va:#x}, {want_end:#x})")

    for desc, (drop, size, align, visit, create) in DESCRIPTORS.items():
        if drop == 0:
            raw_drop = int.from_bytes(read_va(xi, desc, 8), "little")
            expect(raw_drop == 0 and desc not in rel, f"desc {desc:#x} drop != 0")
        else:
            expect(rel.get(desc) == drop, f"desc {desc:#x} drop {rel.get(desc)} != {drop:#x}")
        got_size = int.from_bytes(read_va(xi, desc + 0x08, 8), "little")
        got_align = int.from_bytes(read_va(xi, desc + 0x10, 8), "little")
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
            got_val = int.from_bytes(read_va(xi, val_ptr, 8), "little")
            expect(got_val == want_val, f"opt tuple {tuple_va:#x} val {got_val} != {want_val}")

    # Clock thunk 0x3d5e950 -> GOT slot 0x64df5a0 -> 0x141b1e0.
    expect(rel.get(CLOCK_SLOT) == 0x141B1E0, f"clock slot {CLOCK_SLOT:#x} -> {rel.get(CLOCK_SLOT)}")
    _, _, thunk = decode_fde(xi, 0x3D5E950)
    expect(
        len(thunk) == 1 and thunk[0].op == "jmpi" and thunk[0].a == ("m", None, None, 1, CLOCK_SLOT, False),
        "clock thunk 0x3d5e950 mismatch",
    )

    # Top-level cls constructor 0x43cfe60 (2 children) and row loop 0x4504270 (19 children).
    _, _, ctor = decode_fde(xi, 0x43CFE60)
    expect(
        any(i.op == "mov" and i.a == ("m", X.RBX, None, 1, 0x10, False) and i.b == ("i", 2) for i in ctor),
        "cls constructor 0x43cfe60 len != 2",
    )
    _, _, rloop = decode_fde(xi, 0x4504270)
    expect(
        any(i.op == "cmp" and i.a == ("m", X.RSI, None, 1, 0x10, False) and i.b == ("i", 0x13) for i in rloop),
        "row loop 0x4504270 child count != 19",
    )

    # Enum jump tables: 4-arm 0x44e8940 (0x7d01a4), 8-arm 0x44ec010 (0x7d01e0), 16-arm 0x44f3140 (0x7d0268).
    for jt_va, arity, rsp_off in ((0x7D01A4, 4, 0), (0x7D01E0, 8, 0), (0x7D0268, 16, 8)):
        for tag in range(arity):
            disp = struct.unpack("<i", read_va(xi, jt_va + tag * 4, 4))[0]
            target = jt_va + disp
            ins = X.decode(lambda a, n: xi.blob[xi.offset(a):xi.offset(a) + n], target)
            expect(
                ins.op == "mov" and ins.a == ("m", X.RSP, None, 1, rsp_off, False) and ins.b == ("i", tag),
                f"enum table {jt_va:#x} arm {tag} -> {target:#x}: {ins.op} {ins.a} {ins.b}",
            )

    return fails


def execute_cls(xi, cls_buf, heap_init=None, patches=None):
    """Execute #115 0x43cfe60 + 0x43cfeb0 end-to-end via tools/x86_115.py."""
    assert len(cls_buf) == 0x18
    rel = xi.relative()
    m = X.Machine(xi, patches)
    m.real = REAL_EXEC_FNS
    m.step_limit = 5_000_000
    m.memory.reset(0x800000)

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
    m.memory.put_bytes(field_va, cls_buf)

    assert m.run(0x43CFE60, {X.RDI: root_va}) == root_va
    ret = m.run(0x43CFEB0, {X.RDI: field_va, X.RSI: root_va}) & 0xFF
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


# All 13 map layouts: (stride, key_len, val_off, parent, keys, vals, val_size, len_off, edges).
M_MARGIN_TABLES = (0x48, 4, 0x8, 0x2C0, 0x2C8, 0x0, 0x40, 0x2F6, 0x2F8)
M_TIERS = (0x28, 8, 0x8, 0x160, 0x168, 0x0, 0x20, 0x1C2, 0x1C8)
M_DATE_PAIR = (0x18, 4, 0x8, 0xB0, 0xB8, 0x0, 0x10, 0xE6, 0xE8)
M_U64_QWORD = (0x10, 8, 0x8, 0x0, 0x8, 0x60, 0x8, 0xBA, 0xC0)
M_U64_POS = (0x48, 8, 0x8, 0x2C0, 0x2C8, 0x0, 0x40, 0x322, 0x328)
M_ADDR_OPT_BOOLS = (0x16, 20, 0x14, 0x0, 0x8, 0xE8, 0x2, 0xE6, 0x100)
M_U64_PX = (0x38, 8, 0x8, 0x210, 0x218, 0x0, 0x30, 0x272, 0x278)
M_KEY16_VAL38 = (0x48, 16, 0x10, 0xB0, 0x0, 0xB8, 0x38, 0x322, 0x328)
M_KEY16_VAL28 = (0x38, 16, 0x10, 0xB0, 0x0, 0xB8, 0x28, 0x272, 0x278)
M_KEY16_VAL20 = (0x30, 16, 0x10, 0x210, 0x160, 0x0, 0x20, 0x21A, 0x220)
M_ADDR_CLOCK = (0x20, 20, 0x14, 0x0, 0x8, 0xE4, 0xC, 0x16A, 0x170)
M_ADDR_VAL18 = (0x30, 20, 0x18, 0x0, 0x110, 0x8, 0x18, 0x1EE, 0x1F0)
M_ENUM16_SET = (0x20, 1, 0x8, 0x0, 0x114, 0x8, 0x18, 0x112, 0x120)

class Builder:
    def __init__(self, tree_maps=False, gap=0):
        self.ptr = H + 0x10000
        self.heap = {}
        self.tree_maps = tree_maps
        self.gap = gap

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
        buf = bytearray(0x48)
        if rows:
            raw = b"".join(rows)
            struct.pack_into("<QQQ", buf, 0, len(rows) + 1, self.alloc(raw), len(rows))
            struct.pack_into("<Q", buf, 0x30, len(rows))
        return bytes(buf)

    def mk_u64_set(self, keys, multi=False):
        if not keys:
            return b"\x00" * 0x18
        if multi and len(keys) == 3:
            left = bytearray(0x68)
            struct.pack_into("<Q", left, 0x8, keys[0])
            struct.pack_into("<HH", left, 0x60, 0, 1)
            right = bytearray(0x68)
            struct.pack_into("<Q", right, 0x8, keys[2])
            struct.pack_into("<HH", right, 0x60, 1, 1)
            lva = self.alloc(left)
            rva = self.alloc(right)
            root = bytearray(0x68 + 16)
            struct.pack_into("<Q", root, 0x8, keys[1])
            struct.pack_into("<HH", root, 0x60, 0, 1)
            struct.pack_into("<QQ", root, 0x68, lva, rva)
            root_va = self.alloc(root)
            for idx, va in ((0, lva), (1, rva)):
                b = bytearray(self.heap[va])
                struct.pack_into("<Q", b, 0x0, root_va)
                struct.pack_into("<H", b, 0x60, idx)
                self.heap[va] = bytes(b)
            return struct.pack("<QQQ", root_va, 1, 3)
        node = bytearray(0x68)
        for i, k in enumerate(keys):
            struct.pack_into("<Q", node, 0x8 + 8 * i, k)
        struct.pack_into("<HH", node, 0x60, 0, len(keys))
        return struct.pack("<QQQ", self.alloc(node), 0, len(keys))

    def mk_addr_set(self, addrs, multi=False):
        if not addrs:
            return b"\x00" * 0x18
        if multi and len(addrs) == 3:
            left = bytearray(0xE8)
            left[0x8:0x8 + 20] = addrs[0]
            struct.pack_into("<HH", left, 0xE4, 0, 1)
            right = bytearray(0xE8)
            right[0x8:0x8 + 20] = addrs[2]
            struct.pack_into("<HH", right, 0xE4, 1, 1)
            lva = self.alloc(left)
            rva = self.alloc(right)
            root = bytearray(0xE8 + 16)
            root[0x8:0x8 + 20] = addrs[1]
            struct.pack_into("<HH", root, 0xE4, 0, 1)
            struct.pack_into("<QQ", root, 0xE8, lva, rva)
            root_va = self.alloc(root)
            for idx, va in ((0, lva), (1, rva)):
                b = bytearray(self.heap[va])
                struct.pack_into("<Q", b, 0x0, root_va)
                struct.pack_into("<H", b, 0xE4, idx)
                self.heap[va] = bytes(b)
            return struct.pack("<QQQ", root_va, 1, 3)
        node = bytearray(0xE8)
        for i, a in enumerate(addrs):
            node[0x8 + 20 * i:0x8 + 20 * (i + 1)] = a
        struct.pack_into("<HH", node, 0xE4, 0, len(addrs))
        return struct.pack("<QQQ", self.alloc(node), 0, len(addrs))

    def mk_map(self, layout, entries, wrap=False):
        stride, key_len, val_off, parent_off, keys_off, vals_off, val_size, len_off, edges_off = layout
        n = len(entries)
        if n == 0:
            return b"\x00" * 0x20
        if not self.tree_maps:
            cap = n + 1 if wrap else n
            buf = bytearray(cap * stride)
            head = cap - 1 if wrap else 0
            for idx, (k, v) in enumerate(entries):
                slot = (head + idx) % cap
                base = slot * stride
                assert len(k) == key_len and len(v) == val_size
                buf[base:base + key_len] = k
                if self.gap and val_off > key_len:
                    buf[base + key_len:base + val_off] = bytes([self.gap] * (val_off - key_len))
                buf[base + val_off:base + val_off + val_size] = v
                if self.gap and val_off + val_size < stride:
                    buf[base + val_off + val_size:base + stride] = bytes([self.gap] * (stride - val_off - val_size))
            return struct.pack("<QQQQ", cap, self.alloc(buf), head, n)
        if n == 3:
            def make_node(k, v, has_edges=False, edges=()):
                size = edges_off + (16 if has_edges else 0)
                nd = bytearray(size)
                nd[keys_off:keys_off + key_len] = k
                nd[vals_off:vals_off + val_size] = v
                struct.pack_into("<HH", nd, len_off - 2, 0, 1)
                if has_edges:
                    struct.pack_into("<QQ", nd, edges_off, edges[0], edges[1])
                return nd
            lva = self.alloc(make_node(*entries[0]))
            rva = self.alloc(make_node(*entries[2]))
            root_va = self.alloc(make_node(*entries[1], has_edges=True, edges=(lva, rva)))
            for idx, va in ((0, lva), (1, rva)):
                b = bytearray(self.heap[va])
                struct.pack_into("<Q", b, parent_off, root_va)
                struct.pack_into("<H", b, len_off - 2, idx)
                self.heap[va] = bytes(b)
            return struct.pack("<QQQQ", NICHE_NONE, root_va, 1, 3)
        nd = bytearray(edges_off)
        for i, (k, v) in enumerate(entries):
            nd[keys_off + i * key_len:keys_off + (i + 1) * key_len] = k
            nd[vals_off + i * val_size:vals_off + (i + 1) * val_size] = v
        struct.pack_into("<HH", nd, len_off - 2, 0, n)
        return struct.pack("<QQQQ", NICHE_NONE, self.alloc(nd), 0, n)


def mk_clock(d, s, f, gap_nibble=0):
    return struct.pack("<III", d | (gap_nibble & 0xF), s, f)


def mk_key16(arm, tag_or_sub, qword=0, gap=0):
    b = bytearray([gap] * 16)
    b[0] = arm
    b[1] = tag_or_sub
    if arm == 1:
        struct.pack_into("<Q", b, 8, qword)
    return bytes(b)


def mk_15b4950(f64_bits, t1, t2, gap=0):
    b = bytearray([gap] * 0x20)
    struct.pack_into("<Q", b, 0x0, f64_bits)
    b[0x8:0x14] = t1 if t1 is not None else (b"\x00" * 4 + bytes([gap] * 8))
    b[0x14:0x20] = t2 if t2 is not None else (b"\x00" * 4 + bytes([gap] * 8))
    return bytes(b)


def mk_px30(f0, f1, f2, q, opt_t, gap=0):
    b = bytearray([gap] * 0x30)
    struct.pack_into("<QQQQ", b, 0x0, f0, f1, f2, q)
    b[0x20:0x2C] = opt_t if opt_t is not None else (b"\x00" * 4 + bytes([gap] * 8))
    return bytes(b)


def build_fixture(tree_maps=False, gap=0):
    B = Builder(tree_maps=tree_maps, gap=gap)
    addr = lambda i: bytes([(i * 17 + j) & 0xFF for j in range(20)])
    date1, date2 = 0xFD0645, 0xFD0655
    clk1 = mk_clock(date1 << 4, 1234, 5678, gap)
    clk2 = mk_clock(date2 << 4, 4321, 8765, gap)

    rows = []
    for row_idx in range(3):
        r = bytearray([gap] * 0x510)

        # [0] PerpMeta (+0x0, 0x60B)
        meta = bytearray([gap] * 0x60)
        if row_idx == 0:
            a0 = bytearray([gap] * 0x20)
            a0[0x0:0x18] = B.mk_string("BTC")
            struct.pack_into("<I", a0, 0x18, 5)
            a0[0x1C] = 0
            a0[0x1D] = 3
            a1 = bytearray([gap] * 0x20)
            a1[0x0:0x18] = B.mk_string("")
            struct.pack_into("<I", a1, 0x18, 9)
            a1[0x1C] = 2
            a1[0x1D] = 4
            meta[0x0:0x18] = B.mk_vec([bytes(a0), bytes(a1)])
            meta[0x18:0x30] = B.mk_string("main")
            t0 = bytearray([gap] * 0x20)
            struct.pack_into("<I", t0, 0x0, 1)
            struct.pack_into("<QQ", t0, 0x8, 0x88, 0x77)
            t0[0x18] = 3
            t1 = bytearray([gap] * 0x20)
            struct.pack_into("<I", t1, 0x0, 0)
            struct.pack_into("<Q", t1, 0x10, 0x66)
            t1[0x18] = 2
            mt = bytearray([gap] * 0x40)
            mt[0x0:0x18] = B.mk_string("T")
            mt[0x18:0x38] = B.mk_map(M_TIERS, [
                (struct.pack("<Q", 50), bytes(t0)),
                (struct.pack("<Q", 90), bytes(t1)),
            ], wrap=True)
            struct.pack_into("<Q", mt, 0x38, 0x99)
            meta[0x30:0x50] = B.mk_map(M_MARGIN_TABLES, [(struct.pack("<I", 7), bytes(mt))])
        else:
            meta[0x0:0x18] = B.mk_vec([])
            meta[0x18:0x30] = B.mk_string(f"d{row_idx}")
            meta[0x30:0x50] = B.mk_map(M_MARGIN_TABLES, [])
        struct.pack_into("<QQ", meta, 0x50, 0x100 + row_idx, 0x200 + row_idx)
        r[0x0:0x60] = meta

        # [1] user_states (+0x60, 0xe8B)
        us = bytearray([gap] * 0xE8)
        if row_idx == 0:
            def mk_pos(arm, lev_u32, raw_u64, sz, tag_u32, f0, f1, f2, c):
                p = bytearray([gap] * 0x40)
                struct.pack_into("<IIQ", p, 0x0, arm, lev_u32, raw_u64 if arm == 1 else (gap * 0x0101010101010101))
                struct.pack_into("<QQQQQ", p, 0x10, sz, f0, f1, f2, c)
                struct.pack_into("<I", p, 0x38, tag_u32)
                return bytes(p)
            pos_map = B.mk_map(M_U64_POS, [
                (struct.pack("<Q", 1), mk_pos(0, 10, 0, 100, 11, 21, 22, 23, 31)),
                (struct.pack("<Q", 2), mk_pos(1, 20, 999, 200, 12, 24, 25, 26, 32)),
                (struct.pack("<Q", 3), mk_pos(0, 30, 0, 300, 13, 27, 28, 29, 33)),
            ], wrap=True)
            u0 = bytearray([gap] * 0x98)
            u0[0x0:0x20] = pos_map
            struct.pack_into("<Q", u0, 0x20, 0x555)
            u0[0x28:0x48] = B.mk_map(M_DATE_PAIR, [
                (struct.pack("<I", date1), struct.pack("<QQ", 0xA1, 0xA2)),
            ])
            struct.pack_into("<QQQQ", u0, 0x48, 0xB1, 0xB2, 0xB3, 0xB4)
            u0[0x68:0x74] = clk1
            struct.pack_into("<Q", u0, 0x78, 0xDEADBEEF if gap else 0x11111111)
            u0[0x80:0x94] = addr(1)

            u1 = bytearray([gap] * 0x98)
            u1[0x0:0x20] = B.mk_map(M_U64_POS, [])
            struct.pack_into("<Q", u1, 0x20, 0x666)
            u1[0x28:0x48] = B.mk_map(M_DATE_PAIR, [])
            struct.pack_into("<QQQQ", u1, 0x48, 0xC1, 0xC2, 0xC3, 0xC4)
            u1[0x68:0x74] = clk2
            struct.pack_into("<Q", u1, 0x78, 0xCAFEBABE if gap else 0x22222222)
            u1[0x80:0x94] = addr(2)
            us[0x0:0x48] = B.mk_table([bytes(u0), bytes(u1)])

            ir0 = bytearray([gap] * 0x48)
            struct.pack_into("<QQQQQQ", ir0, 0x0, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15)
            struct.pack_into("<I", ir0, 0x30, 0x16)
            struct.pack_into("<QQ", ir0, 0x38, 0x9999 if gap else 0x1234, 701)
            ir1 = bytearray([gap] * 0x48)
            struct.pack_into("<QQQQQQ", ir1, 0x0, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25)
            struct.pack_into("<I", ir1, 0x30, 0x26)
            struct.pack_into("<QQ", ir1, 0x38, 0x8888 if gap else 0x5678, 702)

            or0 = bytearray([gap] * 0x70)
            or0[0x0:0x48] = B.mk_table([bytes(ir0), bytes(ir1)])
            struct.pack_into("<QQ", or0, 0x48, 0x777, 0x4444 if gap else 0x3333)
            or0[0x58:0x6C] = addr(3)
            us[0x48:0x90] = B.mk_table([bytes(or0)])

            us[0x90:0xB0] = B.mk_map(M_U64_QWORD, [
                (struct.pack("<Q", 11), struct.pack("<Q", 111)),
                (struct.pack("<Q", 22), struct.pack("<Q", 222)),
                (struct.pack("<Q", 33), struct.pack("<Q", 333)),
            ], wrap=True)
            us[0xB0:0xC8] = B.mk_addr_set([addr(4), addr(5), addr(6)], multi=True)
            us[0xC8:0xE0] = B.mk_addr_set([addr(7)])
            us[0xE0] = 1
        else:
            us[0x0:0x48] = B.mk_table([])
            us[0x48:0x90] = B.mk_table([])
            us[0x90:0xB0] = B.mk_map(M_U64_QWORD, [])
            us[0xB0:0xC8] = B.mk_addr_set([])
            us[0xC8:0xE0] = B.mk_addr_set([])
            us[0xE0] = 0
        r[0x60:0x148] = us

        # [2] oracle (+0x148, 0x1b0B)
        orc = bytearray([gap] * 0x1B0)
        if row_idx == 0:
            def mk_tri(base_v):
                out = bytearray()
                for k in range(3):
                    e = bytearray([gap] * 0x20)
                    struct.pack_into("<QQ", e, 0x0, base_v + k * 2, base_v + k * 2 + 1)
                    e[0x10:0x1C] = clk1 if k % 2 == 0 else clk2
                    out.extend(e)
                return bytes(out)
            orc[0x0:0x18] = B.mk_vec([mk_tri(100), mk_tri(200)])

            o2 = bytearray([gap] * 0x98)
            def mk_val38(has_opt, u_val, a_idx):
                v = bytearray([gap] * 0x38)
                v18 = bytearray([gap] * 0x18)
                struct.pack_into("<Q", v18, 0x0, 0xE00 + a_idx)
                v18[0x8:0x14] = clk1
                v[0x0:0x20] = B.mk_map(M_ADDR_VAL18, [
                    (addr(10 + a_idx), bytes(v18)),
                    (addr(20 + a_idx), bytes(v18)),
                    (addr(30 + a_idx), bytes(v18)),
                ], wrap=True)
                struct.pack_into("<QQ", v, 0x20, 0xF00 + a_idx, 0xF10 + a_idx)
                struct.pack_into("<Q", v, 0x30, u_val if has_opt else 0)
                return bytes(v)
            o2[0x0:0x20] = B.mk_map(M_KEY16_VAL38, [
                (mk_key16(0, 0, gap=gap), mk_val38(True, 0x701, 1)),
                (mk_key16(0, 1, gap=gap), mk_val38(False, 0, 2)),
                (mk_key16(1, 2, 0xABCD, gap=gap), mk_val38(True, 0x703, 3)),
            ], wrap=True)
            o2[0x20:0x40] = B.mk_map(M_ADDR_CLOCK, [
                (addr(41), clk1),
                (addr(42), clk2),
                (addr(43), clk1),
            ], wrap=True)
            def mk_val28(e_opt, u_opt, f_opt, b0, b1):
                v = bytearray([gap] * 0x28)
                struct.pack_into("<I", v, 0x0, 1 if u_opt is not None else 0)
                struct.pack_into("<Q", v, 0x8, u_opt if u_opt is not None else (gap * 0x0101010101010101))
                struct.pack_into("<I", v, 0x10, 1 if f_opt is not None else 0)
                struct.pack_into("<Q", v, 0x18, f_opt if f_opt is not None else (gap * 0x0101010101010101))
                v[0x20] = b0 if b0 is not None else 2
                v[0x21] = b1 if b1 is not None else 2
                v[0x22] = e_opt if e_opt is not None else 3
                return bytes(v)
            o2[0x40:0x60] = B.mk_map(M_KEY16_VAL28, [
                (mk_key16(0, 1, gap=gap), mk_val28(0, 0x111, 0x3FF0000000000000, 1, 0)),
                (mk_key16(1, 0, 0x10, gap=gap), mk_val28(2, None, None, None, 1)),
                (mk_key16(1, 1, 0x20, gap=gap), mk_val28(None, 0x222, 0x4000000000000000, 0, None)),
            ], wrap=True)
            struct.pack_into("<QQ", o2, 0x60, 0x801, 0x4010000000000000)
            o2[0x70] = 1
            o2[0x71] = 1
            o2[0x72] = 0
            o2[0x78:0x98] = B.mk_map(M_KEY16_VAL20, [
                (mk_key16(0, 0, gap=gap), mk_15b4950(0x3FF0000000000000, clk1, None, gap)),
                (mk_key16(1, 1, 0x33, gap=gap), mk_15b4950(0x4000000000000000, None, clk2, gap)),
                (mk_key16(1, 2, 0x44, gap=gap), mk_15b4950(0x4008000000000000, clk1, clk2, gap)),
            ], wrap=True)
            orc[0x18:0xB0] = o2

            orc[0xB0:0xD0] = B.mk_map(M_U64_PX, [
                (struct.pack("<Q", 1), mk_px30(0x3FF0000000000000, 0x4000000000000000, 0x4008000000000000, 10, clk1, gap)),
                (struct.pack("<Q", 2), mk_px30(0x4010000000000000, 0x4014000000000000, 0x4018000000000000, 20, None, gap)),
                (struct.pack("<Q", 3), mk_px30(0x401C000000000000, 0x4020000000000000, 0x4022000000000000, 30, clk2, gap)),
            ], wrap=True)
            orc[0xD0:0xF0] = mk_15b4950(0x4024000000000000, clk2, clk1, gap)

            orc[0xF0:0x110] = B.mk_map(M_U64_PX, [
                (struct.pack("<Q", 5), mk_px30(0x3FF0000000000000, 0x4000000000000000, 0x4008000000000000, 50, clk1, gap)),
                (struct.pack("<Q", 6), mk_px30(0x4010000000000000, 0x4014000000000000, 0x4018000000000000, 60, None, gap)),
                (struct.pack("<Q", 7), mk_px30(0x401C000000000000, 0x4020000000000000, 0x4022000000000000, 70, clk2, gap)),
            ], wrap=True)
            orc[0x110:0x130] = B.mk_map(M_U64_QWORD, [(struct.pack("<Q", 7), struct.pack("<Q", 77))])
            orc[0x130:0x150] = B.mk_map(M_U64_QWORD, [(struct.pack("<Q", 8), struct.pack("<Q", 88))])
            orc[0x150:0x170] = B.mk_map(M_U64_QWORD, [(struct.pack("<Q", 9), struct.pack("<Q", 99))])
            orc[0x170:0x190] = B.mk_map(M_KEY16_VAL20, [(mk_key16(0, 1, gap=gap), mk_15b4950(0x4026000000000000, None, None, gap))])
            orc[0x190:0x1B0] = mk_15b4950(0x4028000000000000, clk1, None, gap)
        else:
            orc[0x0:0x18] = B.mk_vec([])
            orc[0x18:0x38] = B.mk_map(M_KEY16_VAL38, [])
            orc[0x38:0x58] = B.mk_map(M_ADDR_CLOCK, [])
            orc[0x58:0x78] = B.mk_map(M_KEY16_VAL28, [])
            struct.pack_into("<QQ", orc, 0x78, 0, 0)
            orc[0x88] = 0
            orc[0x89] = 0
            orc[0x8A] = 0
            orc[0x90:0xB0] = B.mk_map(M_KEY16_VAL20, [])
            orc[0xB0:0xD0] = B.mk_map(M_U64_PX, [])
            orc[0xD0:0xF0] = mk_15b4950(0, None, None, gap)
            orc[0xF0:0x110] = B.mk_map(M_U64_PX, [])
            orc[0x110:0x130] = B.mk_map(M_U64_QWORD, [])
            orc[0x130:0x150] = B.mk_map(M_U64_QWORD, [])
            orc[0x150:0x170] = B.mk_map(M_U64_QWORD, [])
            orc[0x170:0x190] = B.mk_map(M_KEY16_VAL20, [])
            orc[0x190:0x1B0] = mk_15b4950(0, None, None, gap)
        r[0x148:0x2F8] = orc

        r[0x2F8:0x318] = B.mk_map(M_DATE_PAIR, [(struct.pack("<I", date1), struct.pack("<QQ", 10 + row_idx, 20 + row_idx))])
        r[0x318:0x338] = B.mk_map(M_U64_QWORD, [(struct.pack("<Q", 1), struct.pack("<Q", 0x3FF0000000000000 + row_idx))])
        r[0x338:0x358] = B.mk_map(M_U64_QWORD, [])
        r[0x358:0x378] = B.mk_map(M_U64_QWORD, [])

        # [17] moh (+0x378, 0x130B)
        moh = bytearray([gap] * 0x130)
        if row_idx == 0:
            struct.pack_into("<Q", moh, 0x0, NICHE_NONE)
            moh[0x8:0x28] = B.mk_map(M_U64_QWORD, [(struct.pack("<Q", 101), struct.pack("<Q", 1001))])
            moh[0x28:0x48] = B.mk_map(M_U64_QWORD, [(struct.pack("<Q", 102), struct.pack("<Q", 1002))])
            struct.pack_into("<QQ", moh, 0x48, 0xAA01, 0xAA02)
            moh[0x58:0x70] = B.mk_u64_set([501, 502, 503], multi=True)
        else:
            tr0 = bytearray([gap] * 0x28)
            struct.pack_into("<QQ", tr0, 0x0, 0xFACE if gap else 0x1111, 0x500 + row_idx)
            tr0[0x10:0x24] = addr(60 + row_idx)
            moh[0x0:0x48] = B.mk_table([bytes(tr0)])

            mr0 = bytearray([gap] * 0x30)
            struct.pack_into("<Q", mr0, 0x0, 0x4010000000000000 + row_idx)
            mr0[0x8] = row_idx
            mr0[0x10:0x1C] = clk1 if row_idx == 1 else (b"\x00" * 4 + bytes([gap] * 8))
            struct.pack_into("<QQ", mr0, 0x20, 0xBEEF if gap else 0x2222, 900 + row_idx)
            moh[0x48:0x90] = B.mk_table([bytes(mr0)])

            if row_idx == 1:
                o8 = bytearray([gap] * 0x40)
                o8[0x0:0x20] = B.mk_map(M_ADDR_OPT_BOOLS, [
                    (addr(71), bytes([1, 0])),
                    (addr(72), bytes([2, gap])),
                    (addr(73), bytes([0, 1])),
                ], wrap=True)
                o8[0x20:0x40] = B.mk_map(M_U64_QWORD, [(struct.pack("<Q", 81), struct.pack("<Q", 810))])
                moh[0x90:0xD0] = o8
            else:
                struct.pack_into("<Q", moh, 0x90, UNCREATED)

            struct.pack_into("<Q", moh, 0xD0, 0x600 + row_idx)
            moh[0xD8:0xE4] = clk1
            moh[0xE4:0xF0] = clk2
            moh[0xF0] = 0 if row_idx == 1 else 3
            moh[0xF1] = row_idx & 1

            for qi in range(6):
                struct.pack_into("<Q", moh, 0xF8 + 8 * qi, 0x700 + row_idx * 10 + qi)

            bx = bytearray([gap] * 0xB0)
            bx[0x0:0x18] = B.mk_string(f"hip{row_idx}")
            bx[0x18:0x30] = B.mk_string(f"dex{row_idx}")
            bx[0x30:0x50] = B.mk_map(M_U64_QWORD, [(struct.pack("<Q", 301 + row_idx), struct.pack("<Q", 3001 + row_idx))])
            bx[0x50:0x70] = B.mk_map(M_ENUM16_SET, [
                (bytes([0 if row_idx == 1 else 7]), B.mk_addr_set([addr(80 + row_idx)])),
                (bytes([8 if row_idx == 1 else 15]), B.mk_addr_set([addr(82 + row_idx)])),
                (bytes([22 if row_idx == 1 else 3]), B.mk_addr_set([addr(84 + row_idx)])),
            ], wrap=True)
            bx[0x70:0x84] = addr(90 + row_idx)
            if row_idx == 1:
                bx[0x84] = 1
                bx[0x85:0x99] = addr(95)
                bx[0x99] = 0
            else:
                bx[0x84] = 0
                bx[0x99] = 1
                bx[0x9A:0xAE] = addr(96)
            struct.pack_into("<Q", moh, 0x128, B.alloc(bx))
        r[0x378:0x4A8] = moh

        for off, val in ((0x4A8, 0x300), (0x4B0, 0x400), (0x4B8, 0x600), (0x4C0, 0x700), (0x4E0, 0xE00), (0x4E8, 0x1200)):
            struct.pack_into("<Q", r, off, val + row_idx)
        r[0x4C8:0x4E0] = B.mk_u64_set([10, 20, 30], multi=True) if row_idx == 0 else B.mk_u64_set([])
        r[0x4F0:0x4FC] = clk1
        r[0x4FC:0x508] = clk2
        r[0x508] = row_idx & 1
        r[0x509] = 7 + row_idx

        rows.append(bytes(r))

    cls_field = B.mk_vec(rows)
    return cls_field, B.heap


# Independent Python reference spec (mirrors our planned Rust implementation 1-to-1!)
class Sink:
    def __init__(self):
        self.leaves = {}

    def put(self, path, data):
        self.leaves.setdefault(path, bytearray()).extend(data)

    def qword(self, path, b, off):
        self.put(path, b[off:off + 8])

    def unit(self, path, b, off):
        self.put(path + (0,), b[off:off + 8])
        self.put(path + (1,), b"")

    def clock(self, path, b, off):
        self.put(path, packed_clock_bytes(b[off:off + 12]))

    def date(self, path, b, off):
        d = days_from_ce(struct.unpack_from("<I", b, off)[0])
        self.put(path, struct.pack("<i", d))

    def string(self, path, b, heap):
        ptr, ln = struct.unpack_from("<QQ", b, 8)
        self.put(path, struct.pack("<Q", ln))
        if ln:
            self.put(path, heap[ptr][:ln])

    def to_tree(self):
        def build(items, depth):
            groups = {}
            for p, v in items:
                groups.setdefault(p[depth], []).append((p, v))
            out = []
            for idx in sorted(groups):
                g = groups[idx]
                if len(g) == 1 and len(g[0][0]) == depth + 1:
                    out.append((idx, bytes(g[0][1])))
                else:
                    out.append((idx, build(g, depth + 1)))
            return out
        return build(sorted(self.leaves.items()), 0)


def read_map(field, layout, heap):
    stride, key_len, val_off, parent_off, keys_off, vals_off, val_size, len_off, edges_off = layout
    cap, ptr, head, ln = struct.unpack("<QQQQ", field)
    if ln == 0:
        return []
    if cap == NICHE_NONE:
        out = []
        def walk_node(va, h):
            nd = heap[va]
            n = struct.unpack_from("<H", nd, len_off)[0]
            for i in range(n + 1):
                if h > 0:
                    walk_node(struct.unpack_from("<Q", nd, edges_off + 8 * i)[0], h - 1)
                if i < n:
                    k = nd[keys_off + i * key_len:keys_off + (i + 1) * key_len]
                    v = nd[vals_off + i * val_size:vals_off + (i + 1) * val_size]
                    out.append((k, v))
        walk_node(ptr, head)
        return out
    buf = heap[ptr]
    out = []
    for i in range(ln):
        slot = (head + i) % cap
        base = slot * stride
        out.append((buf[base:base + key_len], buf[base + val_off:base + val_off + val_size]))
    return out


def read_set(field, heap, width, keys_off, len_off, edges_off):
    root, height, count = struct.unpack("<QQQ", field)
    if count == 0:
        return []
    out = []
    def walk_node(va, h):
        nd = heap[va]
        n = struct.unpack_from("<H", nd, len_off)[0]
        for i in range(n + 1):
            if h > 0:
                walk_node(struct.unpack_from("<Q", nd, edges_off + 8 * i)[0], h - 1)
            if i < n:
                out.append(nd[keys_off + i * width:keys_off + (i + 1) * width])
    walk_node(root, height)
    return out


def spec_cls(cls_field, heap):
    s = Sink()
    ptr, ln = struct.unpack_from("<QQ", cls_field, 8)
    rows_raw = heap[ptr][:ln * 0x510] if ln else b""

    def visit_map(p, b, layout, fn):
        for k, v in read_map(b, layout, heap):
            fn(k, v)
        s.put(p + (2,), b[0x18:0x20])

    def visit_table(p, b, stride, koff, klen, voff, vlen, fn):
        tptr, tlen = struct.unpack_from("<QQ", b, 8)
        if tlen:
            raw = heap[tptr][:tlen * stride]
            for i in range(tlen):
                row = raw[i * stride:(i + 1) * stride]
                s.put(p + (0,), row[koff:koff + klen])
                fn(row[voff:voff + vlen])
        s.put(p + (2,), b[0x30:0x38])

    def visit_u64_set(p, b):
        for k in read_set(b, heap, 8, 0x8, 0x62, 0x68):
            s.put(p + (0,), k)
        s.put(p + (1,), b[0x10:0x18])

    def visit_addr_set(p, b):
        for a in read_set(b, heap, 20, 0x8, 0xE6, 0xE8):
            s.put(p + (0,), a)
        s.put(p + (1,), b[0x10:0x18])

    def visit_opt_time(p, b):
        some = struct.unpack_from("<I", b, 0)[0] != 0
        if some:
            s.clock(p + (0,), b, 0)
        s.put(p + (1,), struct.pack("<Q", int(some)))

    def visit_15b4950(p, b):
        s.qword(p + (0,), b, 0x0)
        visit_opt_time(p + (1,), b[0x8:0x14])
        visit_opt_time(p + (2,), b[0x14:0x20])

    def visit_px30(p, b):
        s.qword(p + (0,), b, 0x0)
        s.qword(p + (1,), b, 0x8)
        s.qword(p + (2,), b, 0x10)
        visit_opt_time(p + (3,), b[0x20:0x2C])
        s.qword(p + (4,), b, 0x18)

    def visit_key16(p, k):
        if k[0] == 1:
            s.qword(p + (1,), k, 8)
            s.put(p + (2, 0), struct.pack("<Q", k[1]))
            s.put(p + (3,), struct.pack("<Q", 1))
        else:
            s.put(p + (0, 0), struct.pack("<Q", k[1]))
            s.put(p + (3,), struct.pack("<Q", 0))

    for ri in range(ln):
        r = rows_raw[ri * 0x510:(ri + 1) * 0x510]
        # [0] meta
        m = r[0:0x60]
        ap, al = struct.unpack_from("<QQ", m, 8)
        araw = heap[ap][:al * 0x20] if al else b""
        for ai in range(al):
            a = araw[ai * 0x20:(ai + 1) * 0x20]
            s.put((0, 0, 0, 0, 0), a[0x1D:0x1E])
            s.string((0, 0, 0, 0, 1), a[0:0x18], heap)
            s.put((0, 0, 0, 0, 2), a[0x18:0x1C])
            s.put((0, 0, 0, 0, 3, 0), struct.pack("<Q", a[0x1C]))
        s.put((0, 0, 0, 1), m[0x10:0x18])
        s.qword((0, 0, 1), m, 0x50)
        def visit_mt(k, v):
            s.put((0, 0, 2, 0), k)
            s.string((0, 0, 2, 1, 0), v[0:0x18], heap)
            def visit_tier(tk, tv):
                s.unit((0, 0, 2, 1, 1, 0), tk, 0)
                s.put((0, 0, 2, 1, 1, 1, 0), tv[0x18:0x19])
                s.unit((0, 0, 2, 1, 1, 1, 1), tv, 0x10)
                tg = struct.unpack_from("<I", tv, 0)[0]
                if tg == 1:
                    s.unit((0, 0, 2, 1, 1, 1, 2, 0), tv, 8)
                s.put((0, 0, 2, 1, 1, 1, 2, 1), struct.pack("<Q", int(tg == 1)))
            visit_map((0, 0, 2, 1, 1), v[0x18:0x38], M_TIERS, visit_tier)
            s.qword((0, 0, 2, 1, 2), v, 0x38)
        visit_map((0, 0, 2), m[0x30:0x50], M_MARGIN_TABLES, visit_mt)
        s.qword((0, 0, 3), m, 0x58)
        s.string((0, 0, 4), m[0x18:0x30], heap)

        # [1] user_states
        us = r[0x60:0x148]
        def visit_user(u):
            s.unit((0, 1, 0, 1, 0), u, 0x48)
            def visit_pos(pk, pv):
                s.put((0, 1, 0, 1, 1, 0, 0), pk)
                s.unit((0, 1, 0, 1, 1, 0, 1, 0), pv, 0x10)
                arm = struct.unpack_from("<I", pv, 0)[0]
                if arm == 1:
                    s.put((0, 1, 0, 1, 1, 0, 1, 1, 1), pv[4:8])
                    s.unit((0, 1, 0, 1, 1, 0, 1, 1, 2), pv, 8)
                    s.put((0, 1, 0, 1, 1, 0, 1, 1, 3), struct.pack("<Q", 1))
                else:
                    s.put((0, 1, 0, 1, 1, 0, 1, 1, 0), pv[4:8])
                    s.put((0, 1, 0, 1, 1, 0, 1, 1, 3), struct.pack("<Q", 0))
                s.put((0, 1, 0, 1, 1, 0, 1, 2), pv[0x38:0x3C])
                for j in range(3):
                    s.unit((0, 1, 0, 1, 1, 0, 1, 3, j), pv, 0x18 + 8 * j)
                s.unit((0, 1, 0, 1, 1, 0, 1, 4), pv, 0x30)
            visit_map((0, 1, 0, 1, 1, 0), u[0x0:0x20], M_U64_POS, visit_pos)
            s.qword((0, 1, 0, 1, 1, 1), u, 0x20)
            visit_map((0, 1, 0, 1, 2), u[0x28:0x48], M_DATE_PAIR, lambda dk, dv: (
                s.date((0, 1, 0, 1, 2, 0), dk, 0),
                s.qword((0, 1, 0, 1, 2, 1, 0), dv, 0),
                s.qword((0, 1, 0, 1, 2, 1, 1), dv, 8),
            ))
            s.clock((0, 1, 0, 1, 3), u, 0x68)
            s.qword((0, 1, 0, 1, 4, 0), u, 0x50)
            s.qword((0, 1, 0, 1, 4, 1), u, 0x58)
            s.qword((0, 1, 0, 1, 5), u, 0x60)
        visit_table((0, 1, 0), us[0x0:0x48], 0x98, 0x80, 20, 0x0, 0x78, visit_user)
        visit_addr_set((0, 1, 1), us[0xB0:0xC8])
        s.put((0, 1, 2), us[0xE0:0xE1])
        visit_map((0, 1, 3), us[0x90:0xB0], M_U64_QWORD, lambda k, v: (s.put((0, 1, 3, 0), k), s.unit((0, 1, 3, 1), v, 0)))
        def visit_u4_val(v):
            s.unit((0, 1, 4, 0, 1, 0), v, 0x48)
            def visit_u4_inner(iv):
                for j in range(2):
                    s.unit((0, 1, 4, 0, 1, 1, 1, 0, 0), iv, 0x8 + 8 * j)
                s.put((0, 1, 4, 0, 1, 1, 1, 0, 1), struct.pack("<Q", 2))
                for j in range(2):
                    s.unit((0, 1, 4, 0, 1, 1, 1, 1, 0), iv, 0x18 + 8 * j)
                s.put((0, 1, 4, 0, 1, 1, 1, 1, 1), struct.pack("<Q", 2))
                s.unit((0, 1, 4, 0, 1, 1, 1, 2), iv, 0x28)
                s.unit((0, 1, 4, 0, 1, 1, 1, 3), iv, 0x0)
                s.put((0, 1, 4, 0, 1, 1, 1, 4), iv[0x30:0x34])
            visit_table((0, 1, 4, 0, 1, 1), v[0x0:0x48], 0x48, 0x40, 8, 0x0, 0x38, visit_u4_inner)
        visit_table((0, 1, 4, 0), us[0x48:0x90], 0x70, 0x58, 20, 0x0, 0x50, visit_u4_val)
        visit_addr_set((0, 1, 5), us[0xC8:0xE0])

        # [2] oracle
        orc = r[0x148:0x2F8]
        op, ol = struct.unpack_from("<QQ", orc, 8)
        oraw = heap[op][:ol * 0x60] if ol else b""
        for oi in range(ol):
            elem = oraw[oi * 0x60:(oi + 1) * 0x60]
            for k in range(3):
                e = elem[k * 0x20:(k + 1) * 0x20]
                s.clock((0, 2, 0, 0, 0, 0), e, 0x10)
                s.unit((0, 2, 0, 0, 0, 1), e, 0x0)
                s.unit((0, 2, 0, 0, 0, 2), e, 0x8)
            s.put((0, 2, 0, 0, 1), struct.pack("<Q", 3))
        s.put((0, 2, 0, 1), orc[0x10:0x18])
        visit_15b4950((0, 2, 1), orc[0x190:0x1B0])
        o2 = orc[0x18:0xB0]
        def visit_o20(k, v):
            visit_key16((0, 2, 2, 0, 0), k)
            visit_map((0, 2, 2, 0, 1, 0), v[0x0:0x20], M_ADDR_VAL18, lambda ak, av: (
                s.put((0, 2, 2, 0, 1, 0, 0), ak),
                s.clock((0, 2, 2, 0, 1, 0, 1, 0), av, 0x8),
                s.unit((0, 2, 2, 0, 1, 0, 1, 1), av, 0x0),
            ))
            uopt = struct.unpack_from("<Q", v, 0x30)[0]
            if uopt != 0:
                s.unit((0, 2, 2, 0, 1, 1, 0), v, 0x30)
            s.put((0, 2, 2, 0, 1, 1, 1), struct.pack("<Q", int(uopt != 0)))
            s.qword((0, 2, 2, 0, 1, 2, 0), v, 0x28)
            s.qword((0, 2, 2, 0, 1, 2, 1), v, 0x20)
        visit_map((0, 2, 2, 0), o2[0x0:0x20], M_KEY16_VAL38, visit_o20)
        visit_map((0, 2, 2, 1), o2[0x20:0x40], M_ADDR_CLOCK, lambda ak, av: (
            s.put((0, 2, 2, 1, 0), ak),
            s.clock((0, 2, 2, 1, 1), av, 0),
        ))
        o22 = o2[0x40:0x78]
        s.put((0, 2, 2, 2, 0, 0, 0), struct.pack("<Q", o22[0x30]))
        s.qword((0, 2, 2, 2, 0, 1), o22, 0x20)
        s.qword((0, 2, 2, 2, 0, 2), o22, 0x28)
        s.put((0, 2, 2, 2, 0, 3), o22[0x31:0x32])
        s.put((0, 2, 2, 2, 0, 4), o22[0x32:0x33])
        def visit_o221(k, v):
            visit_key16((0, 2, 2, 2, 1, 0), k)
            if v[0x22] != 3:
                s.put((0, 2, 2, 2, 1, 1, 0, 0, 0), struct.pack("<Q", v[0x22]))
            s.put((0, 2, 2, 2, 1, 1, 0, 1), struct.pack("<Q", int(v[0x22] != 3)))
            if struct.unpack_from("<I", v, 0x0)[0] == 1:
                s.qword((0, 2, 2, 2, 1, 1, 1, 0), v, 0x8)
            s.put((0, 2, 2, 2, 1, 1, 1, 1), struct.pack("<Q", int(struct.unpack_from("<I", v, 0x0)[0] == 1)))
            if struct.unpack_from("<I", v, 0x10)[0] == 1:
                s.qword((0, 2, 2, 2, 1, 1, 2, 0), v, 0x18)
            s.put((0, 2, 2, 2, 1, 1, 2, 1), struct.pack("<Q", int(struct.unpack_from("<I", v, 0x10)[0] == 1)))
            for bi, boff in ((3, 0x20), (4, 0x21)):
                if v[boff] != 2:
                    s.put((0, 2, 2, 2, 1, 1, bi, 0), v[boff:boff + 1])
                s.put((0, 2, 2, 2, 1, 1, bi, 1), struct.pack("<Q", int(v[boff] != 2)))
        visit_map((0, 2, 2, 2, 1), o22[0x0:0x20], M_KEY16_VAL28, visit_o221)
        visit_map((0, 2, 2, 3), o2[0x78:0x98], M_KEY16_VAL20, lambda k, v: (
            visit_key16((0, 2, 2, 3, 0), k),
            visit_15b4950((0, 2, 2, 3, 1), v),
        ))
        visit_map((0, 2, 3, 0), orc[0xB0:0xD0], M_U64_PX, lambda k, v: (
            s.put((0, 2, 3, 0, 0), k),
            visit_px30((0, 2, 3, 0, 1), v),
        ))
        visit_15b4950((0, 2, 3, 1), orc[0xD0:0xF0])
        visit_map((0, 2, 4), orc[0xF0:0x110], M_U64_PX, lambda k, v: (
            s.put((0, 2, 4, 0), k),
            visit_px30((0, 2, 4, 1), v),
        ))
        visit_map((0, 2, 5), orc[0x110:0x130], M_U64_QWORD, lambda k, v: (s.put((0, 2, 5, 0), k), s.put((0, 2, 5, 1), v)))
        for ci, off in ((6, 0x130), (7, 0x150)):
            visit_map((0, 2, ci), orc[off:off + 0x20], M_U64_QWORD, lambda k, v, ci=ci: (s.put((0, 2, ci, 0), k), s.unit((0, 2, ci, 1), v, 0)))
        visit_map((0, 2, 8), orc[0x170:0x190], M_KEY16_VAL20, lambda k, v: (
            visit_key16((0, 2, 8, 0), k),
            visit_15b4950((0, 2, 8, 1), v),
        ))

        # [3..8, 9, 10..16, 17, 18]
        for ci, off in ((3, 0x4A8), (4, 0x4B0), (6, 0x4B8), (7, 0x4C0), (18, 0x4E8)):
            s.unit((0, ci), r, off)
        s.put((0, 5), r[0x508:0x509])
        visit_map((0, 8), r[0x2F8:0x318], M_DATE_PAIR, lambda dk, dv: (
            s.date((0, 8, 0), dk, 0),
            s.qword((0, 8, 1, 0), dv, 0),
            s.qword((0, 8, 1, 1), dv, 8),
        ))
        visit_u64_set((0, 9), r[0x4C8:0x4E0])
        for ci, off in ((10, 0x318), (15, 0x338), (16, 0x358)):
            visit_map((0, ci), r[off:off + 0x20], M_U64_QWORD, lambda k, v, ci=ci: (s.put((0, ci, 0), k), s.put((0, ci, 1), v)))
        s.put((0, 11), r[0x509:0x50A])
        s.clock((0, 12), r, 0x4F0)
        s.clock((0, 13), r, 0x4FC)
        s.qword((0, 14), r, 0x4E0)

        # [17] moh
        moh = r[0x378:0x4A8]
        if struct.unpack_from("<Q", moh, 0)[0] == NICHE_NONE:
            visit_map((0, 17, 0), moh[0x8:0x28], M_U64_QWORD, lambda k, v: (s.put((0, 17, 0, 0), k), s.unit((0, 17, 0, 1), v, 0)))
            visit_map((0, 17, 1), moh[0x28:0x48], M_U64_QWORD, lambda k, v: (s.put((0, 17, 1, 0), k), s.unit((0, 17, 1, 1), v, 0)))
            s.qword((0, 17, 2, 0), moh, 0x50)
            s.qword((0, 17, 2, 1), moh, 0x48)
            visit_u64_set((0, 17, 3), moh[0x58:0x70])
            s.put((0, 17, 10), struct.pack("<Q", 0))
        else:
            for ci, off in ((0, 0x100), (1, 0x108), (2, 0x110), (3, 0x118), (4, 0xF8), (5, 0x120)):
                s.qword((0, 17, 4, ci), moh, off)
            bx = heap[struct.unpack_from("<Q", moh, 0x128)[0]][:0xB0]
            s.string((0, 17, 5, 0), bx[0x0:0x18], heap)
            s.string((0, 17, 5, 1), bx[0x18:0x30], heap)
            s.put((0, 17, 5, 2), bx[0x70:0x84])
            for ci, off in ((3, 0x84), (4, 0x99)):
                if bx[off] == 1:
                    s.put((0, 17, 5, ci, 0), bx[off + 1:off + 21])
                s.put((0, 17, 5, ci, 1), struct.pack("<Q", int(bx[off] == 1)))
            visit_map((0, 17, 5, 5), bx[0x30:0x50], M_U64_QWORD, lambda k, v: (s.put((0, 17, 5, 5, 0), k), s.unit((0, 17, 5, 5, 1), v, 0)))
            def visit_b56(k, v):
                b0 = k[0]
                if b0 < 8:
                    s.put((0, 17, 5, 6, 0, 0, 0), struct.pack("<Q", b0))
                    s.put((0, 17, 5, 6, 0, 1), struct.pack("<Q", 15))
                else:
                    s.put((0, 17, 5, 6, 0, 1), struct.pack("<Q", b0 - 8))
                visit_addr_set((0, 17, 5, 6, 1), v)
            visit_map((0, 17, 5, 6), bx[0x50:0x70], M_ENUM16_SET, visit_b56)
            s.clock((0, 17, 6, 0), moh, 0xD8)
            s.clock((0, 17, 6, 1), moh, 0xE4)
            s.qword((0, 17, 6, 2), moh, 0xD0)
            s.put((0, 17, 6, 3, 0), struct.pack("<Q", moh[0xF0]))
            s.put((0, 17, 6, 4), moh[0xF1:0xF2])
            visit_table((0, 17, 7, 0), moh[0x0:0x48], 0x28, 0x10, 20, 0x8, 8, lambda v: s.unit((0, 17, 7, 0, 1), v, 0))
            if struct.unpack_from("<Q", moh, 0x90)[0] != UNCREATED:
                o8 = moh[0x90:0xD0]
                def visit_o80(ak, av):
                    s.put((0, 17, 8, 0, 0, 0), ak)
                    if av[0] != 2:
                        s.put((0, 17, 8, 0, 0, 1, 0, 0), av[0:1])
                        s.put((0, 17, 8, 0, 0, 1, 0, 1), av[1:2])
                    s.put((0, 17, 8, 0, 0, 1, 1), struct.pack("<Q", int(av[0] != 2)))
                visit_map((0, 17, 8, 0, 0), o8[0x0:0x20], M_ADDR_OPT_BOOLS, visit_o80)
                visit_map((0, 17, 8, 0, 1), o8[0x20:0x40], M_U64_QWORD, lambda k, v: (s.put((0, 17, 8, 0, 1, 0), k), s.put((0, 17, 8, 0, 1, 1), v)))
                s.put((0, 17, 8, 1), struct.pack("<Q", 1))
            else:
                s.put((0, 17, 8, 1), struct.pack("<Q", 0))
            def visit_m9(v):
                s.qword((0, 17, 9, 1, 0, 0), v, 0)
                s.put((0, 17, 9, 1, 0, 1, 0), struct.pack("<Q", v[8]))
                visit_opt_time((0, 17, 9, 1, 1), v[0x10:0x1C])
            visit_table((0, 17, 9), moh[0x48:0x90], 0x30, 0x28, 8, 0x0, 0x20, visit_m9)
            s.put((0, 17, 10), struct.pack("<Q", 1))

    s.put((1,), cls_field[0x10:0x18])
    return s.to_tree()



def count_leaves(node):
    if isinstance(node, bytes):
        return 1
    return sum(count_leaves(c) for _, c in node)


def check_rust_implementation(cls_src, fields_src, locus_src, root_src, test_src):
    """Bind locus_cls.rs, locus_cls_fields.rs, locus.rs, checkpoint_root.rs, and 32-byte BLAKE3 roots."""
    fails = []

    def expect(cond, msg):
        if not cond:
            fails.append(msg)

    def const_int(src, name):
        m = re.search(rf"const {name}: (?:usize|u64) = (0x[0-9a-fA-F]+|\d+);", src)
        return int(m.group(1), 0) if m else None

    for name, want in (("CLS", 0x7C0), ("CLS_LEN", 0x18), ("ROW", 0x510), ("META", 0x0), ("ASSET", 0x20)):
        got = const_int(cls_src, name)
        expect(got == want, f"locus_cls.{name}: {got} != {want:#x}")

    for name, want in (
        ("USER_STATES", 0x60), ("USER_STATES_LEN", 0xE8),
        ("ORACLE", 0x148), ("ORACLE_LEN", 0x1B0),
        ("HALTED_ASSETS", 0x4C8), ("HALTED_ASSETS_LEN", 0x18),
        ("MOH", 0x378), ("MOH_LEN", 0x130),
        ("ORACLE_TRI_STRIDE", 0x60), ("MOH_BOX_LEN", 0xB0),
    ):
        got = const_int(fields_src, name)
        expect(got == want, f"locus_cls_fields.{name}: {got} != {want:#x}")

    expect("const MOH_OPT_NONE: u64 = NICHE_NONE + 1;" in fields_src, "MOH_OPT_NONE")
    expect("const UNREAD" not in cls_src, "locus_cls.rs must not retain UNREAD gate")
    expect("if leaves.iter().any(|(path, _)| path[0] == 0)" not in cls_src, "nonempty cls gate must be lifted")

    want_tables = {
        "TBL_US_USERS": (0x98, 0x80, 20, 0x0, 0x78),
        "TBL_US_META": (0x70, 0x58, 20, 0x0, 0x50),
        "TBL_US_INNER": (0x48, 0x40, 8, 0x0, 0x38),
        "TBL_MOH_ADDR_UNIT": (0x28, 0x10, 20, 0x8, 8),
        "TBL_MOH_U64_ENTRY": (0x30, 0x28, 8, 0x0, 0x20),
    }
    for name, want in want_tables.items():
        m = re.search(
            rf"const {name}: Table = Table \{{\s*stride: (\w+),\s*key_off: (\w+),\s*"
            rf"key_len: (\w+),\s*val_off: (\w+),\s*val_len: (\w+),?\s*\}};",
            fields_src,
        )
        got = tuple(int(x, 0) for x in m.groups()) if m else None
        expect(got == want, f"{name}: {got} != {want}")

    want_maps = {
        "MAP_U64_POS": M_U64_POS,
        "MAP_DATE_PAIR": M_DATE_PAIR,
        "MAP_U64_QWORD": M_U64_QWORD,
        "MAP_KEY16_VAL38": M_KEY16_VAL38,
        "MAP_ADDR_VAL18": M_ADDR_VAL18,
        "MAP_ADDR_CLOCK": M_ADDR_CLOCK,
        "MAP_KEY16_VAL28": M_KEY16_VAL28,
        "MAP_KEY16_VAL20": M_KEY16_VAL20,
        "MAP_U64_PX": M_U64_PX,
        "MAP_ADDR_OPT_BOOLS": M_ADDR_OPT_BOOLS,
        "MAP_ENUM16_SET": M_ENUM16_SET,
    }
    for name, want in want_maps.items():
        m = re.search(
            rf"const {name}: Map = Map \{{\s*stride: (\w+),\s*key: (\w+),\s*offset: (\w+),\s*"
            rf"slots: \((\w+), (\w+), (\w+), (\w+), (\w+), (\w+)\),?\s*\}};",
            fields_src,
        )
        got = tuple(int(x, 0) for x in m.groups()) if m else None
        expect(got == want, f"{name}: {got} != {want}")

    for call in ("user_states(", "oracle(", "halted_assets(", "moh("):
        expect(call in cls_src, f"locus_cls.rs missing {call}")

    expect(bool(re.search(r"^\s*children\[1\] = locus_cls::subtree\(", locus_src, re.M)), "locus.rs children[1] wiring")
    expect(bool(re.search(r"^mod locus_cls_fields;$", root_src, re.M)), "checkpoint_root.rs mod locus_cls_fields")

    empty_pat = r",\s*".join(f"0x{EMPTY_CLS_BLAKE3[i:i + 2]}" for i in range(0, 64, 2))
    pop_pat = r",\s*".join(f"0x{POP_CLS_BLAKE3[i:i + 2]}" for i in range(0, 64, 2))
    expect(bool(re.search(empty_pat, test_src)), "tests/checkpoint_locus_cls.rs empty-cls 32-byte BLAKE3 root")
    expect(bool(re.search(pop_pat, test_src)), "tests/checkpoint_locus_cls.rs populated-cls 32-byte BLAKE3 root")
    return fails


def run_mutation_controls(xi, rel, cls_src, fields_src, locus_src, root_src, test_src):
    """Apply 47 non-vacuous mutation controls (12 relocation, 15 executed ELF, 20 Rust)."""
    # 1) 12 relocation rebinding controls.
    rel_targets = [
        ("top-level cls visit", 0x64793A8 + 24),
        ("Clearinghouse row loop visit", 0x647A010 + 24),
        ("[1] user_states visit", 0x648DF10 + 24),
        ("[1.0] user_states table visit", 0x648DCB8 + 24),
        ("[1.0] Leverage enum visit", 0x648D600 + 24),
        ("[2] oracle visit", 0x648DF38 + 24),
        ("[2.2] key16 enum visit", 0x6477160 + 24),
        ("[2.2.2.1] val28 visit", 0x6477D18 + 24),
        ("[9] halted_assets visit", 0x648CC78 + 24),
        ("[17] moh visit", 0x648E000 + 24),
        ("[17.5] moh Box visit", 0x648CCC8 + 24),
        ("[17.5.6] 16-arm enum visit", 0x6477AC0 + 24),
    ]
    for label, slot in rel_targets:
        mut_rel = dict(rel)
        mut_rel[slot] = rel[slot] + 0x10
        assert check_binary_static(xi, mut_rel), f"relocation control missed: {label}"

    # 2) 15 executed #115 ELF byte-mutation controls.
    f_ring, h_ring = build_fixture(tree_maps=False, gap=0)
    sp_ring = spec_cls(f_ring, h_ring)
    f_tree, h_tree = build_fixture(tree_maps=True, gap=0)
    sp_tree = spec_cls(f_tree, h_tree)

    elf_mutations = [
        # (label, va, old_b, new_b, use_tree, want_ret)
        ("cls create child len 2->1", 0x43CFE94, 0x02, 0x01, False, 3),
        ("row loop arity check 19->18", 0x4504486, 0x13, 0x12, False, 3),
        ("[1] user_states bool off 0xe0->0xe1", 0x44FD126, 0xE0, 0xE1, False, 4),
        ("[1.0] user_states table key off 0x80->0x78", 0x46A4F70, 0x80, 0x78, False, 4),
        ("[1.0] Leverage enum tag cmp 1->2", 0x4307A9D, 0x01, 0x02, False, 4),
        ("[1.0] tree iter M_U64_POS keys off 0x2c8->0x2c0", 0x37C5D77, 0xC8, 0xC0, True, 4),
        ("[2] oracle [1] off 0x190->0x198", 0x391878E, 0x90, 0x98, False, 4),
        ("[2.2.0] key16 enum arm cmp 1->2", 0x364CA79, 0x01, 0x02, False, 4),
        ("[2.3] tree iter M_U64_PX keys off 0x218->0x210", 0x37C63F7, 0x18, 0x10, True, 4),
        ("[2.2.2.1] val28 opt enum off 0x22->0x21", 0x41F9B8D, 0x22, 0x21, False, 4),
        ("[9] halted_assets count off 0x10->0x08", 0x450F8B4, 0x10, 0x08, False, 4),
        ("[17] moh Arm 0 [1] off 0x28->0x08", 0x44E771C, 0x28, 0x08, False, 4),
        ("[17.4] moh qword0 off 0x8->0x0", 0x44E756D, 0x08, 0x00, False, 4),
        ("[17.5.6] 16-arm enum Arm 0 code 0->1", 0x44F316D, 0x00, 0x01, False, 4),
        ("[17.7] moh table ptr shift +8->+0", 0x46A51B6, 0x08, 0x00, False, 4),
    ]
    for label, va, old_b, new_b, use_tree, want_ret in elf_mutations:
        actual = xi.blob[xi.offset(va)]
        assert actual == old_b, f"{label}: byte at {va:#x} is {actual:#x}, expected {old_b:#x}"
        buf = f_tree if use_tree else f_ring
        hp = h_tree if use_tree else h_ring
        spec = sp_tree if use_tree else sp_ring
        ret, tree, _ = execute_cls(xi, buf, hp, patches={va: new_b})
        if want_ret == 4:
            assert ret == 4 and tree != spec, f"ELF control missed: {label}"
        else:
            assert ret == want_ret and tree is None, f"ELF arity control missed: {label} (got ret={ret})"

    # 3) 20 Rust source mutation controls.
    rust_mutations = [
        ("CLS offset", "cls", "const CLS: usize = 0x7c0;", "const CLS: usize = 0x7c8;"),
        ("ROW stride", "cls", "const ROW: usize = 0x510;", "const ROW: usize = 0x508;"),
        ("USER_STATES offset", "fields", "const USER_STATES: usize = 0x60;", "const USER_STATES: usize = 0x68;"),
        ("ORACLE offset", "fields", "const ORACLE: usize = 0x148;", "const ORACLE: usize = 0x150;"),
        ("HALTED_ASSETS offset", "fields", "const HALTED_ASSETS: usize = 0x4c8;", "const HALTED_ASSETS: usize = 0x4d0;"),
        ("MOH offset", "fields", "const MOH: usize = 0x378;", "const MOH: usize = 0x380;"),
        ("MOH_BOX_LEN", "fields", "const MOH_BOX_LEN: usize = 0xb0;", "const MOH_BOX_LEN: usize = 0xa8;"),
        ("MOH_OPT_NONE", "fields", "const MOH_OPT_NONE: u64 = NICHE_NONE + 1;", "const MOH_OPT_NONE: u64 = NICHE_NONE;"),
        ("TBL_US_USERS", "fields", "stride: 0x98, key_off: 0x80", "stride: 0x98, key_off: 0x78"),
        ("TBL_MOH_ADDR_UNIT", "fields", "stride: 0x28, key_off: 0x10, key_len: 20, val_off: 0x8", "stride: 0x28, key_off: 0x8, key_len: 20, val_off: 0x0"),
        ("MAP_U64_POS", "fields", "(0x2c0, 0x2c8, 0x0, 0x40, 0x322, 0x328)", "(0x2c0, 0x2c8, 0x0, 0x40, 0x320, 0x328)"),
        ("MAP_KEY16_VAL38", "fields", "(0xb0, 0x0, 0xb8, 0x38, 0x322, 0x328)", "(0xb0, 0x0, 0xb0, 0x38, 0x322, 0x328)"),
        ("MAP_ADDR_OPT_BOOLS", "fields", "(0x0, 0x8, 0xe8, 0x2, 0xe6, 0x100)", "(0x0, 0x8, 0xe8, 0x4, 0xe6, 0x100)"),
        ("MAP_ENUM16_SET", "fields", "(0x0, 0x114, 0x8, 0x18, 0x112, 0x120)", "(0x0, 0x110, 0x8, 0x18, 0x112, 0x120)"),
        ("locus.rs child 1", "locus", "children[1] = locus_cls::subtree(", "children[1] = None; // "),
        ("checkpoint_root mod", "root", "mod locus_cls_fields;", "// mod locus_cls_fields;"),
        ("empty-cls BLAKE3 head byte", "test", "0x2e, 0xe2, 0x90, 0x4b", "0x00, 0xe2, 0x90, 0x4b"),
        ("empty-cls BLAKE3 tail byte", "test", "0x1b, 0xf2, 0x7f, 0x5c", "0x1b, 0xf2, 0x7f, 0x00"),
        ("populated-cls BLAKE3 head byte", "test", "0x2e, 0xc2, 0x83, 0xdf", "0x00, 0xc2, 0x83, 0xdf"),
        ("populated-cls BLAKE3 tail byte", "test", "0x66, 0xdf, 0xa4, 0x69", "0x66, 0xdf, 0xa4, 0x00"),
    ]
    for label, which, old, new in rust_mutations:
        srcs = {"cls": cls_src, "fields": fields_src, "locus": locus_src, "root": root_src, "test": test_src}
        assert old in srcs[which], f"Rust control needle missing: {label}"
        srcs[which] = srcs[which].replace(old, new, 1)
        assert check_rust_implementation(srcs["cls"], srcs["fields"], srcs["locus"], srcs["root"], srcs["test"]), f"Rust control missed: {label}"

    return len(rel_targets), len(elf_mutations), len(rust_mutations)


def main():
    ap = argparse.ArgumentParser(description="Verify node #115 complete 19/19 Locus child 1 (cls) reader")
    ap.add_argument("--check", action="store_true", help="Run all static, x86-64 execution, Rust binding, and mutation checks")
    ap.add_argument("--cargo", action="store_true", help="Also run offline-locked hl-node checkpoint_locus/root cargo tests")
    args = ap.parse_args()

    # 1) Authenticate pinned node #115 ELF.
    blob = BINARY.read_bytes()
    sha = hashlib.sha256(blob).hexdigest()
    assert sha == BINARY_SHA256 and len(blob) == BINARY_SIZE
    print(f"PASS: authenticated node #115 {sha} ({len(blob):,} bytes)")

    # 2) Upstream captures table binding.
    row = check_upstream_captures()
    print(f"PASS: upstream captures.tsv row {row['path']} = {row['key']} +{row['compact_offset']} desc={row['descriptor']} visit={row['visit']} create={row['create']}")

    # 3) Static binary verification.
    xi = X.Image(blob)
    rel = xi.relative()
    fails = check_binary_static(xi, rel)
    assert not fails, f"static binary failures: {fails}"
    print(
        f"PASS: verified {len(FDE_RANGES)} exact .eh_frame FDEs, {len(DESCRIPTORS)} R_X86_64_RELATIVE descriptors, "
        f"option tuples (0x648e5d8/0x648e5e8), clock thunk 0x3d5e950->0x64df5a0->0x141b1e0, "
        f"19-child row loop 0x4504270, and 3 enum jump tables (0x7d01a4/0x7d01e0/0x7d0268)"
    )

    # 4) Execute #115 0x43cfe60 + 0x43cfeb0 end-to-end.
    ret_e, tree_e, steps_e = execute_cls(xi, b"\x00" * 0x18)
    spec_e = spec_cls(b"\x00" * 0x18, {})
    assert ret_e == 4 and tree_e == spec_e
    empty_b3 = blake3(encode_reduction_tree(tree_e)).hex()
    assert empty_b3 == EMPTY_CLS_BLAKE3, f"empty cls root {empty_b3} != {EMPTY_CLS_BLAKE3}"
    print(f"PASS: executed empty cls (0x43cfe60+0x43cfeb0): ret={ret_e}, steps={steps_e}, leaves={count_leaves(tree_e)}, BLAKE3={empty_b3}")

    f_ring, h_ring = build_fixture(tree_maps=False, gap=0)
    ret_r, tree_r, steps_r = execute_cls(xi, f_ring, h_ring)
    spec_r = spec_cls(f_ring, h_ring)
    assert ret_r == 4 and tree_r == spec_r
    pop_b3 = blake3(encode_reduction_tree(tree_r)).hex()
    assert pop_b3 == POP_CLS_BLAKE3, f"populated cls root {pop_b3} != {POP_CLS_BLAKE3}"
    print(f"PASS: executed populated 3-row ring cls (19/19 row children): ret={ret_r}, steps={steps_r}, leaves={count_leaves(tree_r)}, BLAKE3={pop_b3}")

    f_tree, h_tree = build_fixture(tree_maps=True, gap=0)
    ret_t, tree_t, steps_t = execute_cls(xi, f_tree, h_tree)
    spec_t = spec_cls(f_tree, h_tree)
    assert ret_t == 4 and tree_t == spec_t == tree_r
    print(f"PASS: executed populated 3-row tree cls (all 13 map layouts in B-tree mode): ret={ret_t}, steps={steps_t}, leaves={count_leaves(tree_t)}, byte-identical to ring")

    f_gap, h_gap = build_fixture(tree_maps=False, gap=0xA5)
    ret_g, tree_g, steps_g = execute_cls(xi, f_gap, h_gap)
    assert ret_g == 4 and tree_g == tree_r
    print(f"PASS: executed unread-gap invariance on #115 (gap=0xa5): ret={ret_g}, steps={steps_g}, byte-identical to gap=0x00")

    # 5) Bind Rust implementation and full 32-byte roots.
    cls_src = RUST_CLS.read_text()
    fields_src = RUST_FIELDS.read_text()
    locus_src = RUST_LOCUS.read_text()
    root_src = RUST_ROOT.read_text()
    test_src = RUST_TEST.read_text()
    rfails = check_rust_implementation(cls_src, fields_src, locus_src, root_src, test_src)
    assert not rfails, f"Rust implementation binding failures: {rfails}"
    print("PASS: Rust implementation constants, 5 table layouts, 11 map slot tuples, locus.rs child-1 wiring, and empty+populated cls BLAKE3 roots match #115")

    # 6) Non-vacuous mutation controls.
    n_rel, n_elf, n_rust = run_mutation_controls(xi, rel, cls_src, fields_src, locus_src, root_src, test_src)
    total = n_rel + n_elf + n_rust
    print(f"PASS: {total}/{total} non-vacuous mutation controls rejected ({n_rel} relocation, {n_elf} executed ELF, {n_rust} Rust source)")

    # 7) Optional cargo test gate.
    if args.cargo:
        base = [
            "cargo", "+1.95.0", "test", "--offline", "--locked",
            "--manifest-path", str(ROOT / "src/hl-node/Cargo.toml"),
        ]
        subprocess.run(base + ["--lib", "checkpoint_root"], cwd=ROOT, check=True)
        subprocess.run(
            base + ["--test", "checkpoint_locus*", "--test", "checkpoint_hyper_evm", "--test", "checkpoint_root"],
            cwd=ROOT, check=True,
        )
        print("PASS: cargo +1.95.0 offline-locked checkpoint_root/locus/hyper_evm tests")


if __name__ == "__main__":
    main()
