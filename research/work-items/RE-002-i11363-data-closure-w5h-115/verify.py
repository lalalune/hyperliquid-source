#!/usr/bin/env python3
"""RE-002 #11363 node #115: Wave 5 Track B Part 8 (`node-runtime` #3927) data closure verifier (pure stdlib).

Static parsing only; never executes artifacts/node/115/hl-node.
Compiles clean `#![forbid(unsafe_code)]` Rust 1.95.0 probes (`src.rs` + `loc_abci_state_info_handler.rs`)
for `x86_64-unknown-linux-gnu` twice from scratch in isolated offline temporary directories
(proving pass A == pass B determinism) with zero Cargo, zero crates.io dependencies, and
zero target byte transplantation.

Usage:
  python3 -B verify.py --check               verify committed data.bin + records.json + shard
  python3 -B verify.py --self-test           --check plus 12 fail-closed negative controls
  python3 -B verify.py --rebuild --self-test dual clean offline rustc 1.95.0 rebuild + self-test
  python3 -B verify.py --write --register --self-test
                                             dual rebuild, write artifacts + index, then self-test
"""
import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD_REL = "research/data-windows/data-closure-w5h-115.json"
RECORDS_REL = "research/work-items/RE-002-i11363-data-closure-w5h-115/records.json"
DATA_BIN_REL = "research/work-items/RE-002-i11363-data-closure-w5h-115/data.bin"
R_X86_64_RELATIVE = 8
SOURCE_KIND = (
    "rustc 1.95.0 compiled object from committed clean-room Wave 5h data probes "
    "(src.rs + loc_abci_state_info_handler.rs, dual clean offline builds); "
    "jump-table & relative-LUT offsets verified against node #115; .data.rel.ro/.data slots "
    "zeroed with .rela.dyn R_X86_64_RELATIVE audit"
)
BOUNDARY_BASIS = (
    "Complete compiled input section placed by RIP-relative relocation of a "
    "node-runtime binary-inventory function or pointer reached from one"
)

RUSTC_FLAGS = [
    "--target=x86_64-unknown-linux-gnu",
    "--edition=2021",
    "-Copt-level=3",
    "-Ccodegen-units=1",
    "-Coverflow-checks=on",
    "-Csymbol-mangling-version=v0",
    "-Cdebuginfo=0",
    "--crate-type=lib",
    "--emit=obj",
]

LOC_TARGETS = [
    ('loc_112_64', (42, 112, 64)),
    ('loc_686_1', (42, 686, 1)),
    ('loc_693_1', (42, 693, 1)),
    ('loc_820_5', (42, 820, 5)),
    ('loc_822_24', (42, 822, 24)),
    ('loc_823_36', (42, 823, 36)),
    ('loc_827_27', (42, 827, 27)),
]

VT_CONFIG = [
    ('vt1_d1_s176_a8', 32, (0, 24), 176, 8),
    ('vt2_d0_s8_a8', 40, (24, 32), 8, 8),
]

PTR_SHAPE_CONFIG = [
    ("local_key", 8, (0,)),
    ("str_ptr_3", 24, (0, 8, 16)),
    ("str_ptr_4", 32, (0, 8, 16, 24)),
    ("fn_ptr_4", 32, (0, 8, 16, 24)),
    ("fn_ptr_42", 336, tuple(range(0, 336, 8))),
]

SHARD_SPECS = [
    (0x449f96, 25, '.rodata', 'node-runtime', 'rodata_lit', '0x5961a30',
     'format_args! template (0x449f96)',
     dict(needle=b'\x12skipping bad file \xc0\x02: \xc0\x00')),
    (0x452160, 16, '.rodata', 'node-runtime', 'rodata_lit', '0x5a6e1e0',
     'f64 pair [3.0, 3.0] constant (0x452160)',
     dict(needle=b'\x00\x00\x00\x00\x00\x00\x08@\x00\x00\x00\x00\x00\x00\x08@')),
    (0x4547f0, 16, '.rodata', 'node-runtime', 'rodata_lit', '0x5a6e1e0',
     '[u32; 4] SIMD mask constant [0xc4653600, 0xc4653600, 0, 0] (0x4547f0)',
     dict(needle=b'\x006e\xc4\x006e\xc4\x00\x00\x00\x00\x00\x00\x00\x00')),
    (0x454a60, 16, '.rodata', 'node-runtime', 'rodata_lit', '0x2af45f0',
     '[u32; 4] SIMD bitmask constant [0x01010000, 0, 0, 0] (0x454a60)',
     dict(needle=b'\x00\x00\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00')),
    (0x454ea0, 16, '.rodata', 'node-runtime', 'rodata_lit', '0x5a5e290',
     'f64 pair [1.0, 1.0] constant (0x454ea0)',
     dict(needle=b'\x00\x00\x00\x00\x00\x00\xf0?\x00\x00\x00\x00\x00\x00\xf0?')),
    (0x4559b0, 16, '.rodata', 'node-runtime', 'rodata_lit', '0x2af45f0',
     '[u32; 4] SIMD mask constant [0x0000ffff, 0xffffffff, 0xffffffff, 0xffffffff] (0x4559b0)',
     dict(needle=b'\xff\xff\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff')),
    (0x4567b0, 16, '.rodata', 'node-runtime', 'rodata_lit', '0x2ae7fd0',
     '[u8; 16] constant [2; 16] (0x4567b0)',
     dict(needle=b'\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02')),
    (0x457b20, 32, '.rodata', 'node-runtime', 'rodata_lit', '0x2adce40',
     "string literal 'initializing for network upgrade' (0x457b20)",
     dict(needle=b'initializing for network upgrade')),
    (0x4588a0, 32, '.rodata', 'node-runtime', 'rodata_lit', '0x2af45f0',
     '[u64; 4] SyncStatus str-length table [15, 5, 5, 7] (0x4588a0)',
     dict(needle=b'\x0f\x00\x00\x00\x00\x00\x00\x00\x05\x00\x00\x00\x00\x00\x00\x00\x05\x00\x00\x00\x00\x00\x00\x00\x07\x00\x00\x00\x00\x00\x00\x00')),
    (0x458d80, 8, '.rodata', 'node-runtime', 'rodata_lit', '0x2adce40',
     'f64 constant 840.0 (0x458d80)',
     dict(needle=b'\x00\x00\x00\x00\x00@\x8a@')),
    (0x458f28, 8, '.rodata', 'node-runtime', 'rodata_lit', '0x2adce40',
     'f64 constant 540.0 (0x458f28)',
     dict(needle=b'\x00\x00\x00\x00\x00\xe0\x80@')),
    (0x466aa8, 24, '.rodata', 'node-runtime', 'rodata_lit', '0x5a35f50',
     '[f64; 3] constant [1.0, 3.0, 10.0] (0x466aa8)',
     dict(needle=b'\x00\x00\x00\x00\x00\x00\xf0?\x00\x00\x00\x00\x00\x00\x08@\x00\x00\x00\x00\x00\x00$@')),
    (0x603dc0, 20, '.rodata', 'node-runtime', 'jump_table', '0x2accee0',
     'LLVM 5-entry relative switch jump table for 0x2accee0 (0x603dc0)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[141, 10226, 10213, 238, 1475])),
    (0x603dd4, 16, '.rodata', 'node-runtime', 'jump_table', '0x2accee0',
     'LLVM 4-entry relative switch jump table for 0x2accee0 (0x603dd4)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1522, 10339, 10298, 2036])),
    (0x603de4, 16, '.rodata', 'node-runtime', 'jump_table', '0x2accee0',
     'LLVM 4-entry relative switch jump table for 0x2accee0 (0x603de4)',
     dict(classes=(0, 1, 2, 3), block_offsets=[2083, 10411, 10393, 6672])),
    (0x603df4, 16, '.rodata', 'node-runtime', 'jump_table', '0x2accee0',
     'LLVM 4-entry relative switch jump table for 0x2accee0 (0x603df4)',
     dict(classes=(0, 1, 2, 3), block_offsets=[280, 10316, 10275, 1948])),
    (0x603e04, 16, '.rodata', 'node-runtime', 'jump_table', '0x2accee0',
     'LLVM 4-entry relative switch jump table for 0x2accee0 (0x603e04)',
     dict(classes=(0, 1, 2, 3), block_offsets=[2003, 10375, 10357, 2123])),
    (0x603e14, 16, '.rodata', 'node-runtime', 'jump_table', '0x2accee0',
     'LLVM 4-entry relative switch jump table for 0x2accee0 (0x603e14)',
     dict(classes=(0, 1, 2, 3), block_offsets=[2165, 10488, 10465, 1061])),
    (0x603e24, 20, '.rodata', 'node-runtime', 'jump_table', '0x2accee0',
     'LLVM 5-entry relative switch jump table for 0x2accee0 (0x603e24)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[1173, 10257, 10239, 1424, 2508])),
    (0x603e38, 32, '.rodata', 'node-runtime', 'jump_table', '0x2accee0',
     'LLVM 8-entry relative switch jump table for 0x2accee0 (0x603e38)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7), block_offsets=[6787, 10447, 10429, 7665, 6853, 13059, 13512, 13203])),
    (0x603e58, 20, '.rodata', 'node-runtime', 'jump_table', '0x2ad0db0',
     'LLVM 5-entry relative switch jump table for 0x2ad0db0 (0x603e58)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[138, 10514, 10501, 235, 1122])),
    (0x603e6c, 16, '.rodata', 'node-runtime', 'jump_table', '0x2ad0db0',
     'LLVM 4-entry relative switch jump table for 0x2ad0db0 (0x603e6c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1169, 10627, 10586, 1290])),
    (0x603e7c, 16, '.rodata', 'node-runtime', 'jump_table', '0x2ad0db0',
     'LLVM 4-entry relative switch jump table for 0x2ad0db0 (0x603e7c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1337, 10699, 10663, 1459])),
    (0x603e8c, 16, '.rodata', 'node-runtime', 'jump_table', '0x2ad0db0',
     'LLVM 4-entry relative switch jump table for 0x2ad0db0 (0x603e8c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[277, 10604, 10563, 1202])),
    (0x603e9c, 16, '.rodata', 'node-runtime', 'jump_table', '0x2ad0db0',
     'LLVM 4-entry relative switch jump table for 0x2ad0db0 (0x603e9c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1257, 10681, 10645, 1377])),
    (0x603eac, 16, '.rodata', 'node-runtime', 'jump_table', '0x2ad0db0',
     'LLVM 4-entry relative switch jump table for 0x2ad0db0 (0x603eac)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1419, 10776, 10753, 1490])),
    (0x603ebc, 20, '.rodata', 'node-runtime', 'jump_table', '0x2ad0db0',
     'LLVM 5-entry relative switch jump table for 0x2ad0db0 (0x603ebc)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[1571, 10545, 10527, 1822, 2580])),
    (0x603ed0, 32, '.rodata', 'node-runtime', 'jump_table', '0x2ad0db0',
     'LLVM 8-entry relative switch jump table for 0x2ad0db0 (0x603ed0)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7), block_offsets=[7115, 10735, 10717, 7927, 7166, 13403, 13856, 13547])),
    (0x603ef0, 24, '.rodata', 'node-runtime', 'jump_table', '0x2ad7140',
     'LLVM 6-entry relative switch jump table for 0x2ad7140 (0x603ef0)',
     dict(classes=(0, 1, 2, 3, 4, 5), block_offsets=[76, 929, 916, 181, 252, 19290])),
    (0x603f08, 16, '.rodata', 'node-runtime', 'jump_table', '0x2ad7140',
     'LLVM 4-entry relative switch jump table for 0x2ad7140 (0x603f08)',
     dict(classes=(0, 1, 2, 3), block_offsets=[286, 965, 942, 15203])),
    (0x603f18, 20, '.rodata', 'node-runtime', 'jump_table', '0x2ad7140',
     'LLVM 5-entry relative switch jump table for 0x2ad7140 (0x603f18)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[225, 1006, 988, 295, 370])),
    (0x603f2c, 16, '.rodata', 'node-runtime', 'jump_table', '0x2ad7140',
     'LLVM 4-entry relative switch jump table for 0x2ad7140 (0x603f2c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[407, 1078, 1042, 513])),
    (0x603f3c, 16, '.rodata', 'node-runtime', 'jump_table', '0x2ad7140',
     'LLVM 4-entry relative switch jump table for 0x2ad7140 (0x603f3c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[568, 1160, 1119, 633])),
    (0x603f4c, 16, '.rodata', 'node-runtime', 'jump_table', '0x2ad7140',
     'LLVM 4-entry relative switch jump table for 0x2ad7140 (0x603f4c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[683, 1196, 1178, 709])),
    (0x603f5c, 16, '.rodata', 'node-runtime', 'jump_table', '0x2ad7140',
     'LLVM 4-entry relative switch jump table for 0x2ad7140 (0x603f5c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[756, 1237, 1214, 787])),
    (0x603f6c, 16, '.rodata', 'node-runtime', 'jump_table', '0x2ad7140',
     'LLVM 4-entry relative switch jump table for 0x2ad7140 (0x603f6c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[822, 1283, 1260, 834])),
    (0x603f7c, 16, '.rodata', 'node-runtime', 'jump_table', '0x2ad7140',
     'LLVM 4-entry relative switch jump table for 0x2ad7140 (0x603f7c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[869, 1324, 1306, 8952])),
    (0x603f8c, 16, '.rodata', 'node-runtime', 'jump_table', '0x2ad7140',
     'LLVM 4-entry relative switch jump table for 0x2ad7140 (0x603f8c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[337, 1060, 1024, 442])),
    (0x603f9c, 16, '.rodata', 'node-runtime', 'jump_table', '0x2ad7140',
     'LLVM 4-entry relative switch jump table for 0x2ad7140 (0x603f9c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[479, 1137, 1096, 610])),
    (0x603fac, 24, '.rodata', 'node-runtime', 'jump_table', '0x2ad7140',
     'LLVM 6-entry relative switch jump table for 0x2ad7140 (0x603fac)',
     dict(classes=(0, 1, 2, 3, 4, 5), block_offsets=[5089, 5984, 5972, 5979, 5965, 5991])),
    (0x603fc4, 16, '.rodata', 'node-runtime', 'jump_table', '0x2adce40',
     'LLVM 4-entry relative switch jump table for 0x2adce40 (0x603fc4)',
     dict(classes=(0, 1, 2, 3), block_offsets=[82, 6145, 6132, 204])),
    (0x603fd4, 16, '.rodata', 'node-runtime', 'jump_table', '0x2adce40',
     'LLVM 4-entry relative switch jump table for 0x2adce40 (0x603fd4)',
     dict(classes=(0, 1, 2, 3), block_offsets=[242, 6176, 6158, 367])),
    (0x603fe4, 16, '.rodata', 'node-runtime', 'jump_table', '0x2adce40',
     'LLVM 4-entry relative switch jump table for 0x2adce40 (0x603fe4)',
     dict(classes=(0, 1, 2, 3), block_offsets=[405, 6212, 6194, 605])),
    (0x603ff4, 20, '.rodata', 'node-runtime', 'jump_table', '0x2adce40',
     'LLVM 5-entry relative switch jump table for 0x2adce40 (0x603ff4)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[658, 6267, 6249, 3546, 3599])),
    (0x604008, 16, '.rodata', 'node-runtime', 'jump_table', '0x2adce40',
     'LLVM 4-entry relative switch jump table for 0x2adce40 (0x604008)',
     dict(classes=(0, 1, 2, 3), block_offsets=[3591, 6311, 6285, 4865])),
    (0x604018, 16, '.rodata', 'node-runtime', 'jump_table', '0x2adce40',
     'LLVM 4-entry relative switch jump table for 0x2adce40 (0x604018)',
     dict(classes=(0, 1, 2, 3), block_offsets=[4913, 6363, 6337, 5254])),
    (0x604198, 16, '.rodata', 'node-runtime', 'jump_table', '0x2ae7fd0',
     'LLVM 4-entry relative switch jump table for 0x2ae7fd0 (0x604198)',
     dict(classes=(0, 1, 2, 3), block_offsets=[53, 9943, 9930, 1047])),
    (0x6041a8, 20, '.rodata', 'node-runtime', 'jump_table', '0x2ae7fd0',
     'LLVM 5-entry relative switch jump table for 0x2ae7fd0 (0x6041a8)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[1095, 10062, 10047, 1835, 1911])),
    (0x6041bc, 16, '.rodata', 'node-runtime', 'jump_table', '0x2ae7fd0',
     'LLVM 4-entry relative switch jump table for 0x2ae7fd0 (0x6041bc)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1954, 10122, 10107, 7984])),
    (0x6041cc, 16, '.rodata', 'node-runtime', 'jump_table', '0x2ae7fd0',
     'LLVM 4-entry relative switch jump table for 0x2ae7fd0 (0x6041cc)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1878, 10092, 10077, 4116])),
    (0x6041dc, 16, '.rodata', 'node-runtime', 'jump_table', '0x2ae7fd0',
     'LLVM 4-entry relative switch jump table for 0x2ae7fd0 (0x6041dc)',
     dict(classes=(0, 1, 2, 3), block_offsets=[4159, 10152, 10137, 4219])),
    (0x6041ec, 20, '.rodata', 'node-runtime', 'jump_table', '0x2aeaef0',
     'LLVM 5-entry relative switch jump table for 0x2aeaef0 (0x6041ec)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[110, 15086, 15073, 733, 1584])),
    (0x604200, 20, '.rodata', 'node-runtime', 'jump_table', '0x2aeaef0',
     'LLVM 5-entry relative switch jump table for 0x2aeaef0 (0x604200)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[3258, 15223, 15200, 1621, 2820])),
    (0x604214, 16, '.rodata', 'node-runtime', 'jump_table', '0x2aeaef0',
     'LLVM 4-entry relative switch jump table for 0x2aeaef0 (0x604214)',
     dict(classes=(0, 1, 2, 3), block_offsets=[13539, 2862, 15335, 13563])),
    (0x604224, 28, '.rodata', 'node-runtime', 'jump_table', '0x2aeaef0',
     'LLVM 7-entry relative switch jump table for 0x2aeaef0 (0x604224)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6), block_offsets=[1668, 15386, 15358, 10036, 9977, 7811, 9903])),
    (0x604240, 16, '.rodata', 'node-runtime', 'jump_table', '0x2aeaef0',
     'LLVM 4-entry relative switch jump table for 0x2aeaef0 (0x604240)',
     dict(classes=(0, 1, 2, 3), block_offsets=[9945, 15465, 15414, 11030])),
    (0x604250, 16, '.rodata', 'node-runtime', 'jump_table', '0x2aeaef0',
     'LLVM 4-entry relative switch jump table for 0x2aeaef0 (0x604250)',
     dict(classes=(0, 1, 2, 3), block_offsets=[11077, 15549, 15516, 12103])),
    (0x604260, 20, '.rodata', 'node-runtime', 'jump_table', '0x2aeaef0',
     'LLVM 5-entry relative switch jump table for 0x2aeaef0 (0x604260)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[12133, 15615, 15582, 13708, 13807])),
    (0x604274, 16, '.rodata', 'node-runtime', 'jump_table', '0x2aeaef0',
     'LLVM 4-entry relative switch jump table for 0x2aeaef0 (0x604274)',
     dict(classes=(0, 1, 2, 3), block_offsets=[13750, 15679, 15648, 13817])),
    (0x604284, 16, '.rodata', 'node-runtime', 'jump_table', '0x2aeaef0',
     'LLVM 4-entry relative switch jump table for 0x2aeaef0 (0x604284)',
     dict(classes=(0, 1, 2, 3), block_offsets=[10024, 15498, 15447, 11089])),
    (0x604294, 20, '.rodata', 'node-runtime', 'jump_table', '0x2aeaef0',
     'LLVM 5-entry relative switch jump table for 0x2aeaef0 (0x604294)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[777, 15264, 15246, 20471, 21118])),
    (0x604308, 16, '.rodata', 'node-runtime', 'jump_table', '0x2af45f0',
     'LLVM 4-entry relative switch jump table for 0x2af45f0 (0x604308)',
     dict(classes=(0, 1, 2, 3), block_offsets=[49, 6242, 6229, 286])),
    (0x604318, 20, '.rodata', 'node-runtime', 'jump_table', '0x2af45f0',
     'LLVM 5-entry relative switch jump table for 0x2af45f0 (0x604318)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[325, 6421, 6406, 402, 1076])),
    (0x60432c, 16, '.rodata', 'node-runtime', 'jump_table', '0x2af45f0',
     'LLVM 4-entry relative switch jump table for 0x2af45f0 (0x60432c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1116, 6483, 6468, 1162])),
    (0x604544, 16, '.rodata', 'node-runtime', 'jump_table', '0x2b1df60',
     'LLVM 4-entry relative switch jump table for 0x2b1df60 (0x604544)',
     dict(classes=(0, 1, 2, 3), block_offsets=[135, 223, 4173, 242])),
    (0x604584, 16, '.rodata', 'node-runtime', 'jump_table', '0x2b20040',
     'LLVM 4-entry relative switch jump table for 0x2b20040 (0x604584)',
     dict(classes=(0, 1, 2, 3), block_offsets=[119, 190, 3259, 3072])),
    (0x604594, 16, '.rodata', 'node-runtime', 'jump_table', '0x2b20040',
     'LLVM 4-entry relative switch jump table for 0x2b20040 (0x604594)',
     dict(classes=(0, 1, 2, 3), block_offsets=[3259, 3428, 3072, 3277])),
    (0x60499c, 24, '.rodata', 'node-runtime', 'jump_table', '0x2b41b70',
     'LLVM 6-entry relative switch jump table for 0x2b41b70 (0x60499c)',
     dict(classes=(0, 1, 2, 3, 4, 5), block_offsets=[58, 4014, 4001, 363, 138, 287])),
    (0x6049b4, 16, '.rodata', 'node-runtime', 'jump_table', '0x2b41b70',
     'LLVM 4-entry relative switch jump table for 0x2b41b70 (0x6049b4)',
     dict(classes=(0, 1, 2, 3), block_offsets=[324, 4063, 4027, 489])),
    (0x6049c4, 16, '.rodata', 'node-runtime', 'jump_table', '0x2b41b70',
     'LLVM 4-entry relative switch jump table for 0x2b41b70 (0x6049c4)',
     dict(classes=(0, 1, 2, 3), block_offsets=[531, 4417, 4367, 3399])),
    (0x6049d4, 24, '.rodata', 'node-runtime', 'jump_table', '0x2b41b70',
     'LLVM 6-entry relative switch jump table for 0x2b41b70 (0x6049d4)',
     dict(classes=(0, 1, 2, 3, 4, 5), block_offsets=[171, 4317, 4299, 225, 752, 761])),
    (0x6049ec, 16, '.rodata', 'node-runtime', 'jump_table', '0x2b41b70',
     'LLVM 4-entry relative switch jump table for 0x2b41b70 (0x6049ec)',
     dict(classes=(0, 1, 2, 3), block_offsets=[803, 4484, 4465, 1649])),
    (0x6049fc, 16, '.rodata', 'node-runtime', 'jump_table', '0x2b41b70',
     'LLVM 4-entry relative switch jump table for 0x2b41b70 (0x6049fc)',
     dict(classes=(0, 1, 2, 3), block_offsets=[400, 4081, 4045, 550])),
    (0x604a0c, 16, '.rodata', 'node-runtime', 'jump_table', '0x2b41b70',
     'LLVM 4-entry relative switch jump table for 0x2b41b70 (0x604a0c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[592, 4385, 4335, 826])),
    (0x604a1c, 16, '.rodata', 'node-runtime', 'jump_table', '0x2b41b70',
     'LLVM 4-entry relative switch jump table for 0x2b41b70 (0x604a1c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[690, 1668, 1659, 1654])),
    (0x604ac4, 28, '.rodata', 'node-runtime', 'jump_table', '0x2b67e50',
     'LLVM 7-entry relative switch jump table for 0x2b67e50 (0x604ac4)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6), block_offsets=[143, 393, 380, 569, 303, 221, 3310])),
    (0x604ae0, 16, '.rodata', 'node-runtime', 'jump_table', '0x2b67e50',
     'LLVM 4-entry relative switch jump table for 0x2b67e50 (0x604ae0)',
     dict(classes=(0, 1, 2, 3), block_offsets=[256, 436, 406, 2370])),
    (0x604af0, 16, '.rodata', 'node-runtime', 'jump_table', '0x2b67e50',
     'LLVM 4-entry relative switch jump table for 0x2b67e50 (0x604af0)',
     dict(classes=(0, 1, 2, 3), block_offsets=[340, 451, 421, 1627])),
    (0x6058c6, 63, '.rodata', 'node-runtime', 'rodata_lit', '0x2ad7140',
     "string literal 'failed to find a peer to connect to, retr...' (0x6058c6)",
     dict(needle=b'failed to find a peer to connect to, retrying from initial list')),
    (0x605905, 15, '.rodata', 'node-runtime', 'rodata_lit', '0x2af45f0',
     "pointer-reached string literal 'network upgrade' (0x605905)",
     dict(needle=b'network upgrade', pointer_reached=True)),
    (0x605914, 5, '.rodata', 'node-runtime', 'rodata_lit', '0x2af45f0',
     "pointer-reached string literal 'fresh' (0x605914)",
     dict(needle=b'fresh', pointer_reached=True)),
    (0x605919, 5, '.rodata', 'node-runtime', 'rodata_lit', '0x2af45f0',
     "pointer-reached string literal 'stale' (0x605919)",
     dict(needle=b'stale', pointer_reached=True)),
    (0x60591e, 7, '.rodata', 'node-runtime', 'rodata_lit', '0x2af45f0',
     "pointer-reached string literal 'missing' (0x60591e)",
     dict(needle=b'missing', pointer_reached=True)),
    (0x605925, 10, '.rodata', 'node-runtime', 'rodata_lit', '0x2adce40',
     "pointer-reached string literal 'abci_state' (0x605925)",
     dict(needle=b'abci_state', pointer_reached=True)),
    (0x605a47, 12, '.rodata', 'node-runtime', 'rodata_lit', '0x2adce40',
     "string literal 'got statuses' (0x605a47)",
     dict(needle=b'got statuses')),
    (0x605a53, 44, '.rodata', 'node-runtime', 'rodata_lit', '0x2adce40',
     "string literal 'unable to find at least 2 valid rpc statuses' covering 3 refs (0x605a53)",
     dict(needle=b'unable to find at least 2 valid rpc statuses', covered_addresses=['0x605a53', '0x605a63', '0x605a6f'])),
    (0x605a7f, 15, '.rodata', 'node-runtime', 'rodata_lit', '0x2adce40',
     "string literal 'querying status' (0x605a7f)",
     dict(needle=b'querying status')),
    (0x605a8e, 30, '.rodata', 'node-runtime', 'rodata_lit', '0x2ad7140',
     "string literal 'incorrect rpc response variant' covering 2 refs (0x605a8e)",
     dict(needle=b'incorrect rpc response variant', covered_addresses=['0x605a8e', '0x605a9c'])),
    (0x605b58, 24, '.rodata', 'node-runtime', 'rodata_lit', '0x2aeaef0',
     '[f64; 3] constant [1.0, 2.0, 4.0] (0x605b58)',
     dict(needle=b'\x00\x00\x00\x00\x00\x00\xf0?\x00\x00\x00\x00\x00\x00\x00@\x00\x00\x00\x00\x00\x00\x10@')),
    (0x605c29, 26, '.rodata', 'node-runtime', 'rodata_lit', '0x2b20040',
     "string literal 'kv larger than batch limit' covering 2 refs (0x605c29)",
     dict(needle=b'kv larger than batch limit', covered_addresses=['0x605c29', '0x605c33'])),
    (0x605c92, 42, '.rodata', 'node-runtime', 'rodata_lit', '0x2ad7140',
     "string literal 'rocksdb from tcp stream too large, exiting' (0x605c92)",
     dict(needle=b'rocksdb from tcp stream too large, exiting')),
    (0x605cbc, 17, '.rodata', 'node-runtime', 'rodata_lit', '0x2ad7140',
     "string literal 'RocksDb too large' (0x605cbc)",
     dict(needle=b'RocksDb too large')),
    (0x606f48, 16, '.rodata', 'node-runtime', 'rel_lut', '0x2af45f0',
     'LLVM 4-entry relative lookup table for SyncStatus strings (0x606f48)',
     dict(classes=(0, 1, 2, 3), target_addrs=[6314245, 6314260, 6314265, 6314270])),
    (0x60b9e8, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cad9b0',
     'LLVM 4-entry relative switch jump table for 0x2cad9b0 (0x60b9e8)',
     dict(classes=(0, 1, 2, 3), block_offsets=[64, 4159, 4146, 497])),
    (0x60b9f8, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cad9b0',
     'LLVM 4-entry relative switch jump table for 0x2cad9b0 (0x60b9f8)',
     dict(classes=(0, 1, 2, 3), block_offsets=[554, 4190, 4172, 957])),
    (0x60ba08, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cad9b0',
     'LLVM 4-entry relative switch jump table for 0x2cad9b0 (0x60ba08)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1014, 4226, 4208, 1592])),
    (0x60ba18, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cad9b0',
     'LLVM 4-entry relative switch jump table for 0x2cad9b0 (0x60ba18)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1630, 4262, 4244, 1855])),
    (0x60ba28, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cad9b0',
     'LLVM 4-entry relative switch jump table for 0x2cad9b0 (0x60ba28)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1893, 4298, 4280, 2008])),
    (0x60ba38, 24, '.rodata', 'node-runtime', 'jump_table', '0x2cad9b0',
     'LLVM 6-entry relative switch jump table for 0x2cad9b0 (0x60ba38)',
     dict(classes=(0, 1, 2, 3, 4, 5), block_offsets=[2054, 4381, 4363, 3655, 3527, 3578])),
    (0x60ba50, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cad9b0',
     'LLVM 4-entry relative switch jump table for 0x2cad9b0 (0x60ba50)',
     dict(classes=(0, 1, 2, 3), block_offsets=[3624, 4476, 4417, 3802])),
    (0x60ba60, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cad9b0',
     'LLVM 4-entry relative switch jump table for 0x2cad9b0 (0x60ba60)',
     dict(classes=(0, 1, 2, 3), block_offsets=[3843, 4594, 4535, 3990])),
    (0x60ba70, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cad9b0',
     'LLVM 4-entry relative switch jump table for 0x2cad9b0 (0x60ba70)',
     dict(classes=(0, 1, 2, 3), block_offsets=[3565, 4458, 4399, 3740])),
    (0x60ba80, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cad9b0',
     'LLVM 4-entry relative switch jump table for 0x2cad9b0 (0x60ba80)',
     dict(classes=(0, 1, 2, 3), block_offsets=[3773, 4576, 4517, 3969])),
    (0x60ba90, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cad9b0',
     'LLVM 4-entry relative switch jump table for 0x2cad9b0 (0x60ba90)',
     dict(classes=(0, 1, 2, 3), block_offsets=[3709, 4499, 4440, 3883])),
    (0x60baa0, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cad9b0',
     'LLVM 4-entry relative switch jump table for 0x2cad9b0 (0x60baa0)',
     dict(classes=(0, 1, 2, 3), block_offsets=[3929, 4617, 4558, 4000])),
    (0x60baf0, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cb37d0',
     'LLVM 4-entry relative switch jump table for 0x2cb37d0 (0x60baf0)',
     dict(classes=(0, 1, 2, 3), block_offsets=[53, 9379, 9366, 1050])),
    (0x60bb00, 20, '.rodata', 'node-runtime', 'jump_table', '0x2cb37d0',
     'LLVM 5-entry relative switch jump table for 0x2cb37d0 (0x60bb00)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[1098, 9498, 9483, 1876, 1952])),
    (0x60bb14, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cb37d0',
     'LLVM 4-entry relative switch jump table for 0x2cb37d0 (0x60bb14)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1990, 9558, 9543, 7633])),
    (0x60bb24, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cb37d0',
     'LLVM 4-entry relative switch jump table for 0x2cb37d0 (0x60bb24)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1919, 9528, 9513, 4164])),
    (0x60bb34, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cb37d0',
     'LLVM 4-entry relative switch jump table for 0x2cb37d0 (0x60bb34)',
     dict(classes=(0, 1, 2, 3), block_offsets=[4202, 9588, 9573, 4252])),
    (0x60bb44, 20, '.rodata', 'node-runtime', 'jump_table', '0x2cb6500',
     'LLVM 5-entry relative switch jump table for 0x2cb6500 (0x60bb44)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[110, 14877, 14864, 733, 1600])),
    (0x60bb58, 20, '.rodata', 'node-runtime', 'jump_table', '0x2cb6500',
     'LLVM 5-entry relative switch jump table for 0x2cb6500 (0x60bb58)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[3274, 15011, 14988, 1637, 2836])),
    (0x60bb6c, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cb6500',
     'LLVM 4-entry relative switch jump table for 0x2cb6500 (0x60bb6c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[13315, 2878, 15123, 13339])),
    (0x60bb7c, 28, '.rodata', 'node-runtime', 'jump_table', '0x2cb6500',
     'LLVM 7-entry relative switch jump table for 0x2cb6500 (0x60bb7c)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6), block_offsets=[1684, 15174, 15146, 10052, 9993, 7827, 9919])),
    (0x60bb98, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cb6500',
     'LLVM 4-entry relative switch jump table for 0x2cb6500 (0x60bb98)',
     dict(classes=(0, 1, 2, 3), block_offsets=[9961, 15253, 15202, 11090])),
    (0x60bba8, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cb6500',
     'LLVM 4-entry relative switch jump table for 0x2cb6500 (0x60bba8)',
     dict(classes=(0, 1, 2, 3), block_offsets=[11137, 15337, 15304, 11973])),
    (0x60bbb8, 20, '.rodata', 'node-runtime', 'jump_table', '0x2cb6500',
     'LLVM 5-entry relative switch jump table for 0x2cb6500 (0x60bbb8)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[12003, 15403, 15370, 13484, 13580])),
    (0x60bbcc, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cb6500',
     'LLVM 4-entry relative switch jump table for 0x2cb6500 (0x60bbcc)',
     dict(classes=(0, 1, 2, 3), block_offsets=[13622, 15520, 15464, 13649])),
    (0x60bbdc, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cb6500',
     'LLVM 4-entry relative switch jump table for 0x2cb6500 (0x60bbdc)',
     dict(classes=(0, 1, 2, 3), block_offsets=[13526, 15492, 15436, 13630])),
    (0x60bbec, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cb6500',
     'LLVM 4-entry relative switch jump table for 0x2cb6500 (0x60bbec)',
     dict(classes=(0, 1, 2, 3), block_offsets=[10040, 15286, 15235, 11149])),
    (0x60bbfc, 20, '.rodata', 'node-runtime', 'jump_table', '0x2cb6500',
     'LLVM 5-entry relative switch jump table for 0x2cb6500 (0x60bbfc)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[777, 15052, 15034, 20353, 21000])),
    (0x60bcf8, 20, '.rodata', 'node-runtime', 'jump_table', '0x2cc1120',
     'LLVM 5-entry relative switch jump table for 0x2cc1120 (0x60bcf8)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[87, 11678, 11665, 167, 956])),
    (0x60bd0c, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cc1120',
     'LLVM 4-entry relative switch jump table for 0x2cc1120 (0x60bd0c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[992, 11755, 11714, 1093])),
    (0x60bd1c, 24, '.rodata', 'node-runtime', 'jump_table', '0x2cc1120',
     'LLVM 6-entry relative switch jump table for 0x2cc1120 (0x60bd1c)',
     dict(classes=(0, 1, 2, 3, 4, 5), block_offsets=[1136, 11875, 11857, 4119, 4210, 23430])),
    (0x60bd34, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cc1120',
     'LLVM 4-entry relative switch jump table for 0x2cc1120 (0x60bd34)',
     dict(classes=(0, 1, 2, 3), block_offsets=[4248, 11981, 11958, 7328])),
    (0x60bd44, 20, '.rodata', 'node-runtime', 'jump_table', '0x2cc1120',
     'LLVM 5-entry relative switch jump table for 0x2cc1120 (0x60bd44)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[4162, 12050, 12027, 7342, 7429])),
    (0x60bd58, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cc1120',
     'LLVM 4-entry relative switch jump table for 0x2cc1120 (0x60bd58)',
     dict(classes=(0, 1, 2, 3), block_offsets=[7472, 12132, 12163, 10541])),
    (0x60bd68, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cc1120',
     'LLVM 4-entry relative switch jump table for 0x2cc1120 (0x60bd68)',
     dict(classes=(0, 1, 2, 3), block_offsets=[7395, 12096, 12114, 10467])),
    (0x60bd78, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cc1120',
     'LLVM 4-entry relative switch jump table for 0x2cc1120 (0x60bd78)',
     dict(classes=(0, 1, 2, 3), block_offsets=[10505, 12273, 12250, 10977])),
    (0x60bd88, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cc1120',
     'LLVM 4-entry relative switch jump table for 0x2cc1120 (0x60bd88)',
     dict(classes=(0, 1, 2, 3), block_offsets=[207, 11732, 11691, 1040])),
    (0x60bd98, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cc1120',
     'LLVM 4-entry relative switch jump table for 0x2cc1120 (0x60bd98)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1076, 11815, 11792, 1488])),
    (0x60bda8, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cc1120',
     'LLVM 4-entry relative switch jump table for 0x2cc1120 (0x60bda8)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1524, 11916, 11893, 4260])),
    (0x60bdb8, 20, '.rodata', 'node-runtime', 'jump_table', '0x2cc1120',
     'LLVM 5-entry relative switch jump table for 0x2cc1120 (0x60bdb8)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[4308, 12004, 12073, 7513, 28294])),
    (0x60bdcc, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cc1120',
     'LLVM 4-entry relative switch jump table for 0x2cc1120 (0x60bdcc)',
     dict(classes=(0, 1, 2, 3), block_offsets=[7556, 12194, 12222, 10554])),
    (0x60bddc, 16, '.rodata', 'node-runtime', 'jump_table', '0x2cc1120',
     'LLVM 4-entry relative switch jump table for 0x2cc1120 (0x60bddc)',
     dict(classes=(0, 1, 2, 3), block_offsets=[10602, 12296, 12319, 10992])),
    (0x60bdec, 24, '.rodata', 'node-runtime', 'jump_table', '0x2cc1120',
     'LLVM 6-entry relative switch jump table for 0x2cc1120 (0x60bdec)',
     dict(classes=(0, 1, 2, 3, 4, 5), block_offsets=[18186, 19143, 18891, 18901, 18881, 19138])),
    (0x60eb53, 10, '.rodata', 'node-runtime', 'rodata_lit', '0x2cc1120',
     "pointer-reached string literal 'abci_state' (0x60eb53)",
     dict(needle=b'abci_state', pointer_reached=True)),
    (0x60ed4c, 63, '.rodata', 'node-runtime', 'rodata_lit', '0x2cc1120',
     "string literal 'failed to find a peer to connect to, retr...' (0x60ed4c)",
     dict(needle=b'failed to find a peer to connect to, retrying from initial list')),
    (0x60ed8b, 15, '.rodata', 'node-runtime', 'rodata_lit', '0x2cc1120',
     "pointer-reached string literal 'network upgrade' (0x60ed8b)",
     dict(needle=b'network upgrade', pointer_reached=True)),
    (0x60ed9a, 5, '.rodata', 'node-runtime', 'rodata_lit', '0x2cc1120',
     "pointer-reached string literal 'fresh' (0x60ed9a)",
     dict(needle=b'fresh', pointer_reached=True)),
    (0x60ed9f, 5, '.rodata', 'node-runtime', 'rodata_lit', '0x2cc1120',
     "pointer-reached string literal 'stale' (0x60ed9f)",
     dict(needle=b'stale', pointer_reached=True)),
    (0x60eda4, 7, '.rodata', 'node-runtime', 'rodata_lit', '0x2cc1120',
     "pointer-reached string literal 'missing' (0x60eda4)",
     dict(needle=b'missing', pointer_reached=True)),
    (0x60eec3, 12, '.rodata', 'node-runtime', 'rodata_lit', '0x2cc1120',
     "string literal 'got statuses' (0x60eec3)",
     dict(needle=b'got statuses')),
    (0x60eecf, 44, '.rodata', 'node-runtime', 'rodata_lit', '0x2cc1120',
     "string literal 'unable to find at least 2 valid rpc statuses' covering 3 refs (0x60eecf)",
     dict(needle=b'unable to find at least 2 valid rpc statuses', covered_addresses=['0x60eecf', '0x60eedf', '0x60eeeb'])),
    (0x60eefb, 15, '.rodata', 'node-runtime', 'rodata_lit', '0x2cc1120',
     "string literal 'querying status' (0x60eefb)",
     dict(needle=b'querying status')),
    (0x60ef0a, 30, '.rodata', 'node-runtime', 'rodata_lit', '0x2cc1120',
     "string literal 'incorrect rpc response variant' covering 2 refs (0x60ef0a)",
     dict(needle=b'incorrect rpc response variant', covered_addresses=['0x60ef0a', '0x60ef18'])),
    (0x60efb0, 24, '.rodata', 'node-runtime', 'rodata_lit', '0x2cb6500',
     '[f64; 3] constant [1.0, 2.0, 4.0] (0x60efb0)',
     dict(needle=b'\x00\x00\x00\x00\x00\x00\xf0?\x00\x00\x00\x00\x00\x00\x00@\x00\x00\x00\x00\x00\x00\x10@')),
    (0x60f077, 42, '.rodata', 'node-runtime', 'rodata_lit', '0x2cad9b0',
     "string literal 'rocksdb from tcp stream too large, exiting' (0x60f077)",
     dict(needle=b'rocksdb from tcp stream too large, exiting')),
    (0x60f0a1, 17, '.rodata', 'node-runtime', 'rodata_lit', '0x2cad9b0',
     "string literal 'RocksDb too large' (0x60f0a1)",
     dict(needle=b'RocksDb too large')),
    (0x60f48a, 25, '.rodata', 'node-runtime', 'rodata_lit', '0x2cc1120',
     "string literal 'nv stream execution state' (0x60f48a)",
     dict(needle=b'nv stream execution state')),
    (0x60fa04, 16, '.rodata', 'node-runtime', 'rel_lut', '0x2cc1120',
     'LLVM 4-entry relative lookup table for SyncStatus strings (0x60fa04)',
     dict(classes=(0, 1, 2, 3), target_addrs=[6352267, 6352282, 6352287, 6352292])),
    (0x919b54, 24, '.rodata', 'node-runtime', 'rodata_lit', '0x4fb98f0',
     "string literal 'ClientBlock::hash_quorum' (0x919b54)",
     dict(needle=b'ClientBlock::hash_quorum')),
    (0x919b6c, 34, '.rodata', 'node-runtime', 'rodata_lit', '0x4fba2f0',
     "string literal 'ClientBlock::compute_abci_greeting' (0x919b6c)",
     dict(needle=b'ClientBlock::compute_abci_greeting')),
    (0x92049d, 7, '.rodata', 'node-runtime', 'rodata_lit', '0x526af20',
     "string literal 'allowed' (0x92049d)",
     dict(needle=b'allowed')),
    (0x92a876, 26, '.rodata', 'node-runtime', 'rodata_lit', '0x5443930',
     "string literal 'prepared periodic greeting' (0x92a876)",
     dict(needle=b'prepared periodic greeting')),
    (0x939408, 20, '.rodata', 'node-runtime', 'jump_table', '0x5a5e290',
     'LLVM 5-entry relative switch jump table for 0x5a5e290 (0x939408)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[108, 9140, 1843, 764, 688])),
    (0x93941c, 20, '.rodata', 'node-runtime', 'jump_table', '0x5a5e290',
     'LLVM 5-entry relative switch jump table for 0x5a5e290 (0x93941c)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[738, 1931, 1913, 888, 933])),
    (0x939430, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a5e290',
     'LLVM 4-entry relative switch jump table for 0x5a5e290 (0x939430)',
     dict(classes=(0, 1, 2, 3), block_offsets=[970, 2049, 2031, 6785])),
    (0x939440, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a5e290',
     'LLVM 4-entry relative switch jump table for 0x5a5e290 (0x939440)',
     dict(classes=(0, 1, 2, 3), block_offsets=[925, 2008, 1985, 1369])),
    (0x939450, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a5e290',
     'LLVM 4-entry relative switch jump table for 0x5a5e290 (0x939450)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1421, 2124, 2103, 1429])),
    (0x939460, 20, '.rodata', 'node-runtime', 'jump_table', '0x5a5e290',
     'LLVM 5-entry relative switch jump table for 0x5a5e290 (0x939460)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[1479, 2202, 2181, 1632, 1692])),
    (0x939474, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a5e290',
     'LLVM 4-entry relative switch jump table for 0x5a5e290 (0x939474)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1673, 2282, 2259, 1706])),
    (0x939484, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a5e290',
     'LLVM 4-entry relative switch jump table for 0x5a5e290 (0x939484)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1748, 2305, 2328, 5383])),
    (0x939494, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a5e290',
     'LLVM 4-entry relative switch jump table for 0x5a5e290 (0x939494)',
     dict(classes=(0, 1, 2, 3), block_offsets=[799, 1895, 1877, 841])),
    (0x9394a4, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a5e290',
     'LLVM 4-entry relative switch jump table for 0x5a5e290 (0x9394a4)',
     dict(classes=(0, 1, 2, 3), block_offsets=[876, 1967, 1949, 1303])),
    (0x9394b4, 20, '.rodata', 'node-runtime', 'jump_table', '0x5a5e290',
     'LLVM 5-entry relative switch jump table for 0x5a5e290 (0x9394b4)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[1350, 2085, 2067, 1505, 1547])),
    (0x9394c8, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a5e290',
     'LLVM 4-entry relative switch jump table for 0x5a5e290 (0x9394c8)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1542, 2163, 2145, 1597])),
    (0x9394d8, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a5e290',
     'LLVM 4-entry relative switch jump table for 0x5a5e290 (0x9394d8)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1627, 2241, 2223, 1701])),
    (0x9394e8, 28, '.rodata', 'node-runtime', 'jump_table', '0x5a5e290',
     'LLVM 7-entry relative switch jump table for 0x5a5e290 (0x9394e8)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6), block_offsets=[832, 347, 1561, 1570, 1552, 1579, 1588])),
    (0x939504, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a5e290',
     'LLVM 4-entry relative switch jump table for 0x5a5e290 (0x939504)',
     dict(classes=(0, 1, 2, 3), block_offsets=[5981, 8229, 6348, 6489])),
    (0x939598, 20, '.rodata', 'node-runtime', 'jump_table', '0x5a64aa0',
     'LLVM 5-entry relative switch jump table for 0x5a64aa0 (0x939598)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[83, 3013, 3000, 154, 230])),
    (0x9395ac, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a64aa0',
     'LLVM 4-entry relative switch jump table for 0x5a64aa0 (0x9395ac)',
     dict(classes=(0, 1, 2, 3), block_offsets=[273, 3085, 3044, 1404])),
    (0x9395bc, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a64aa0',
     'LLVM 4-entry relative switch jump table for 0x5a64aa0 (0x9395bc)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1455, 3185, 3144, 1661])),
    (0x9395cc, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a64aa0',
     'LLVM 4-entry relative switch jump table for 0x5a64aa0 (0x9395cc)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1712, 3327, 3304, 2137])),
    (0x9395dc, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a64aa0',
     'LLVM 4-entry relative switch jump table for 0x5a64aa0 (0x9395dc)',
     dict(classes=(0, 1, 2, 3), block_offsets=[2193, 3368, 3350, 2809])),
    (0x9395ec, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a64aa0',
     'LLVM 4-entry relative switch jump table for 0x5a64aa0 (0x9395ec)',
     dict(classes=(0, 1, 2, 3), block_offsets=[2845, 3404, 3386, 2857])),
    (0x9395fc, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a64aa0',
     'LLVM 4-entry relative switch jump table for 0x5a64aa0 (0x9395fc)',
     dict(classes=(0, 1, 2, 3), block_offsets=[2891, 3440, 3422, 17555])),
    (0x93960c, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a64aa0',
     'LLVM 4-entry relative switch jump table for 0x5a64aa0 (0x93960c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[202, 3067, 3026, 1307])),
    (0x93961c, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a64aa0',
     'LLVM 4-entry relative switch jump table for 0x5a64aa0 (0x93961c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1355, 3208, 3167, 1072])),
    (0x93962c, 28, '.rodata', 'node-runtime', 'jump_table', '0x5a64aa0',
     'LLVM 7-entry relative switch jump table for 0x5a64aa0 (0x93962c)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6), block_offsets=[1216, 3126, 3108, 6708, 1582, 1502, 9527])),
    (0x939648, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a64aa0',
     'LLVM 4-entry relative switch jump table for 0x5a64aa0 (0x939648)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1533, 3247, 3226, 2127])),
    (0x939658, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a64aa0',
     'LLVM 4-entry relative switch jump table for 0x5a64aa0 (0x939658)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1620, 3286, 3268, 7802])),
    (0x939668, 24, '.rodata', 'node-runtime', 'jump_table', '0x5a64aa0',
     'LLVM 6-entry relative switch jump table for 0x5a64aa0 (0x939668)',
     dict(classes=(0, 1, 2, 3, 4, 5), block_offsets=[11069, 12568, 12315, 12325, 12305, 12575])),
    (0x939ab4, 32, '.rodata', 'node-runtime', 'jump_table', '0x5a82670',
     'LLVM 8-entry relative switch jump table for 0x5a82670 (0x939ab4)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7), block_offsets=[92, 1062, 1049, 246, 181, 302, 139, 134])),
    (0x939ad4, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a82670',
     'LLVM 4-entry relative switch jump table for 0x5a82670 (0x939ad4)',
     dict(classes=(0, 1, 2, 3), block_offsets=[176, 1134, 1075, 368])),
    (0x939ae4, 20, '.rodata', 'node-runtime', 'jump_table', '0x5a82670',
     'LLVM 5-entry relative switch jump table for 0x5a82670 (0x939ae4)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[349, 1211, 1193, 536, 605])),
    (0x939af8, 24, '.rodata', 'node-runtime', 'jump_table', '0x5a82670',
     'LLVM 6-entry relative switch jump table for 0x5a82670 (0x939af8)',
     dict(classes=(0, 1, 2, 3, 4, 5), block_offsets=[578, 1334, 1311, 810, 753, 763])),
    (0x939b10, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a82670',
     'LLVM 4-entry relative switch jump table for 0x5a82670 (0x939b10)',
     dict(classes=(0, 1, 2, 3), block_offsets=[805, 1465, 1429, 901])),
    (0x939b20, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a82670',
     'LLVM 4-entry relative switch jump table for 0x5a82670 (0x939b20)',
     dict(classes=(0, 1, 2, 3), block_offsets=[868, 1483, 1447, 946])),
    (0x939b30, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a82670',
     'LLVM 4-entry relative switch jump table for 0x5a82670 (0x939b30)',
     dict(classes=(0, 1, 2, 3), block_offsets=[999, 1519, 1501, 1044])),
    (0x939b40, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a82670',
     'LLVM 4-entry relative switch jump table for 0x5a82670 (0x939b40)',
     dict(classes=(0, 1, 2, 3), block_offsets=[228, 1152, 1093, 393])),
    (0x939b50, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a82670',
     'LLVM 4-entry relative switch jump table for 0x5a82670 (0x939b50)',
     dict(classes=(0, 1, 2, 3), block_offsets=[435, 1252, 1229, 615])),
    (0x939b60, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a82670',
     'LLVM 4-entry relative switch jump table for 0x5a82670 (0x939b60)',
     dict(classes=(0, 1, 2, 3), block_offsets=[283, 1170, 1111, 444])),
    (0x939b70, 24, '.rodata', 'node-runtime', 'jump_table', '0x5a82670',
     'LLVM 6-entry relative switch jump table for 0x5a82670 (0x939b70)',
     dict(classes=(0, 1, 2, 3, 4, 5), block_offsets=[496, 1293, 1275, 12360, 620, 675])),
    (0x939b88, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a82670',
     'LLVM 4-entry relative switch jump table for 0x5a82670 (0x939b88)',
     dict(classes=(0, 1, 2, 3), block_offsets=[712, 1411, 1375, 17319])),
    (0x939b98, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a82670',
     'LLVM 4-entry relative switch jump table for 0x5a82670 (0x939b98)',
     dict(classes=(0, 1, 2, 3), block_offsets=[667, 1393, 1357, 13222])),
    (0x939ba8, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a82670',
     'LLVM 4-entry relative switch jump table for 0x5a82670 (0x939ba8)',
     dict(classes=(0, 1, 2, 3), block_offsets=[3391, 8297, 8315, 3481])),
    (0x939bb8, 16, '.rodata', 'node-runtime', 'jump_table', '0x5a82670',
     'LLVM 4-entry relative switch jump table for 0x5a82670 (0x939bb8)',
     dict(classes=(0, 1, 2, 3), block_offsets=[3531, 8333, 8351, 4111])),
    (0x93ab05, 26, '.rodata', 'node-runtime', 'rodata_lit', '0x5a62220',
     "string literal 'gossip rpc request handler' (0x93ab05)",
     dict(needle=b'gossip rpc request handler')),
    (0x93ab1f, 19, '.rodata', 'node-runtime', 'rodata_lit', '0x5a5e290',
     "string literal 'gossip_rpc_requests' (0x93ab1f)",
     dict(needle=b'gossip_rpc_requests')),
    (0x93ab32, 10, '.rodata', 'node-runtime', 'rodata_lit', '0x5a5e290',
     "string literal 'gossip_rpc' (0x93ab32)",
     dict(needle=b'gossip_rpc')),
    (0x93ab71, 17, '.rodata', 'node-runtime', 'rodata_lit', '0x5a62220',
     "string literal 'gossip rpc status' (0x93ab71)",
     dict(needle=b'gossip rpc status')),
    (0x93ab94, 17, '.rodata', 'node-runtime', 'rodata_lit', '0x5a62220',
     "string literal 'gossip_rpc_blocks' (0x93ab94)",
     dict(needle=b'gossip_rpc_blocks')),
    (0x93ac68, 11, '.rodata', 'node-runtime', 'rodata_lit', '0x5a64aa0',
     "string literal 'abci_stream' (0x93ac68)",
     dict(needle=b'abci_stream')),
    (0x93adbf, 25, '.rodata', 'node-runtime', 'rodata_lit', '0x5a35f50',
     "string literal 'validator-publisher/visor' covering 2 refs (0x93adbf)",
     dict(needle=b'validator-publisher/visor', covered_addresses=['0x93adbf', '0x93adc8'])),
    (0x93aee0, 44, '.rodata', 'node-runtime', 'rodata_lit', '0x5a82670',
     "string literal 'unexpected rpc response in query_abci_blocks' (0x93aee0)",
     dict(needle=b'unexpected rpc response in query_abci_blocks')),
    (0x93af0c, 30, '.rodata', 'node-runtime', 'rodata_lit', '0x5a82670',
     "string literal 'incorrect rpc response variant' covering 2 refs (0x93af0c)",
     dict(needle=b'incorrect rpc response variant', covered_addresses=['0x93af0c', '0x93af1a'])),
    (0x93af53, 27, '.rodata', 'node-runtime', 'rodata_lit', '0x2aeaef0',
     "pointer-reached string literal 'node_gossip_priority_config' (0x93af53)",
     dict(needle=b'node_gossip_priority_config', pointer_reached=True)),
    (0x93b19c, 42, '.rodata', 'node-runtime', 'rodata_lit', '0x5a64aa0',
     "string literal 'rocksdb from tcp stream too large, exiting' (0x93b19c)",
     dict(needle=b'rocksdb from tcp stream too large, exiting')),
    (0x93b1c6, 17, '.rodata', 'node-runtime', 'rodata_lit', '0x5a64aa0',
     "string literal 'RocksDb too large' (0x93b1c6)",
     dict(needle=b'RocksDb too large')),
    (0x93b9d4, 76, '.rodata', 'node-runtime', 'rodata_lit', '0x5a82670',
     "string literal 'forward_client_blocks no more blocks from...' (0x93b9d4)",
     dict(needle=b'forward_client_blocks no more blocks from reader, reconnecting to a new peer')),
    (0x93ba86, 42, '.rodata', 'node-runtime', 'rodata_lit', '0x5a82670',
     "string literal 'received old client block, is peer behind?' (0x93ba86)",
     dict(needle=b'received old client block, is peer behind?')),
    (0x93c64c, 14, '.rodata', 'node-runtime', 'rodata_lit', '0x5a64aa0',
     '[u16; 7] gossip TCP port table [4001, 4002, 4003, 4004, 4005, 3998, 3999] (0x93c64c)',
     dict(needle=b'\xa1\x0f\xa2\x0f\xa3\x0f\xa4\x0f\xa5\x0f\x9e\x0f\x9f\x0f')),
    (0x63fe2b8, 40, '.data.rel.ro', 'node-runtime', 'relro_vtable', '0x2aeaef0',
     'dyn Trait 2-method vtable (drop=none, size=8, align=8) (0x63fe2b8)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 22448448}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 22412416}], vtable_key='vt2_d0_s8_a8')),
    (0x6446328, 24, '.data.rel.ro', 'node-runtime', 'relro_loc', '0x2aeaef0',
     'core::panic::Location info_server/src/abci_state_info_handler.rs:822:24 (0x6446328)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4402051}], loc_key='loc_822_24')),
    (0x6446340, 24, '.data.rel.ro', 'node-runtime', 'relro_loc', '0x2aeaef0',
     'core::panic::Location info_server/src/abci_state_info_handler.rs:820:5 (0x6446340)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4402051}], loc_key='loc_820_5')),
    (0x6446358, 24, '.data.rel.ro', 'node-runtime', 'relro_loc', '0x2aeaef0',
     'core::panic::Location info_server/src/abci_state_info_handler.rs:823:36 (0x6446358)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4402051}], loc_key='loc_823_36')),
    (0x6446370, 24, '.data.rel.ro', 'node-runtime', 'relro_loc', '0x2aeaef0',
     'core::panic::Location info_server/src/abci_state_info_handler.rs:827:27 (0x6446370)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4402051}], loc_key='loc_827_27')),
    (0x64463b8, 24, '.data.rel.ro', 'node-runtime', 'relro_loc', '0x2aeaef0',
     'core::panic::Location info_server/src/abci_state_info_handler.rs:686:1 (0x64463b8)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4402051}], loc_key='loc_686_1')),
    (0x64463d0, 24, '.data.rel.ro', 'node-runtime', 'relro_loc', '0x2aeaef0',
     'core::panic::Location info_server/src/abci_state_info_handler.rs:112:64 (0x64463d0)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4402051}], loc_key='loc_112_64')),
    (0x6446f68, 40, '.data.rel.ro', 'node-runtime', 'relro_vtable', '0x2aeaef0',
     'dyn Trait 2-method vtable (drop=none, size=8, align=8) (0x6446f68)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 44641040}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 44618720}], vtable_key='vt2_d0_s8_a8')),
    (0x64471f0, 32, '.data.rel.ro', 'node-runtime', 'relro_vtable', '0x2aeaef0',
     'dyn Trait 1-method vtable (drop=some, size=176, align=8) (0x64471f0)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 44743616}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 44476384}], vtable_key='vt1_d1_s176_a8')),
    (0x64479d0, 16, '.data.rel.ro', 'node-runtime', 'relro_str_slice', '0x2adce40',
     "&'static str fat pointer (len=10) (0x64479d0)",
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 6314277}], str_len=10)),
    (0x644c9b8, 24, '.data.rel.ro', 'node-runtime', 'relro_loc', '0x2cb6500',
     'core::panic::Location info_server/src/abci_state_info_handler.rs:693:1 (0x644c9b8)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4402051}], loc_key='loc_693_1')),
    (0x644c9d0, 24, '.data.rel.ro', 'node-runtime', 'relro_loc', '0x2cb6500',
     'core::panic::Location info_server/src/abci_state_info_handler.rs:822:24 (0x644c9d0)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4402051}], loc_key='loc_822_24')),
    (0x644c9e8, 24, '.data.rel.ro', 'node-runtime', 'relro_loc', '0x2cb6500',
     'core::panic::Location info_server/src/abci_state_info_handler.rs:820:5 (0x644c9e8)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4402051}], loc_key='loc_820_5')),
    (0x644ca00, 24, '.data.rel.ro', 'node-runtime', 'relro_loc', '0x2cb6500',
     'core::panic::Location info_server/src/abci_state_info_handler.rs:823:36 (0x644ca00)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4402051}], loc_key='loc_823_36')),
    (0x644ca18, 24, '.data.rel.ro', 'node-runtime', 'relro_loc', '0x2cb6500',
     'core::panic::Location info_server/src/abci_state_info_handler.rs:827:27 (0x644ca18)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4402051}], loc_key='loc_827_27')),
    (0x644ca30, 24, '.data.rel.ro', 'node-runtime', 'relro_loc', '0x2cb6500',
     'core::panic::Location info_server/src/abci_state_info_handler.rs:686:1 (0x644ca30)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4402051}], loc_key='loc_686_1')),
    (0x644ca48, 24, '.data.rel.ro', 'node-runtime', 'relro_loc', '0x2cb6500',
     'core::panic::Location info_server/src/abci_state_info_handler.rs:112:64 (0x644ca48)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4402051}], loc_key='loc_112_64')),
    (0x644dae0, 16, '.data.rel.ro', 'node-runtime', 'relro_str_slice', '0x2cc1120',
     "&'static str fat pointer (len=10) (0x644dae0)",
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 6351699}], str_len=10)),
    (0x6484050, 40, '.data.rel.ro', 'node-runtime', 'relro_vtable', '0x2aeaef0',
     'dyn Trait 2-method vtable (drop=none, size=8, align=8) (0x6484050)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 69405520}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 69371424}], vtable_key='vt2_d0_s8_a8')),
    (0x64aaf70, 16, '.data.rel.ro', 'node-runtime', 'relro_str_slice', '0x5443930',
     "&'static str fat pointer (len=16) (0x64aaf70)",
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4547792}], str_len=16)),
    (0x64b8078, 40, '.data.rel.ro', 'node-runtime', 'relro_vtable', '0x59ec200',
     'dyn Trait 2-method vtable (drop=none, size=8, align=8) (0x64b8078)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 94585840}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 94552048}], vtable_key='vt2_d0_s8_a8')),
    (0x64b89b0, 16, '.data.rel.ro', 'node-runtime', 'relro_str_slice', '0x2aeaef0',
     "&'static str fat pointer (len=27) (0x64b89b0)",
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 9678675}], str_len=27)),
    (0x64f01b0, 16, '.data', 'node-runtime', 'data_lazylock_16', '0x2aeaef0',
     'std::sync::LazyLock<[u8; 8]> (init -> 0x1568d80, state=3 INCOMPLETE; covers 0x64f01b0, 0x64f01b8 & foundation 0x64f01b1)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 22449536}], covered_addresses=['0x64f01b0', '0x64f01b8'])),
    (0x64fdd00, 32, '.data', 'node-runtime', 'data_lazylock_32', '0x5443930',
     'std::sync::LazyLock<[u8; 24]> (init -> 0x5620340, state=3 INCOMPLETE) (0x64fdd00)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 90309440}])),
]

POINTER_ONLY_SPECS = [
    (0x6400200, 32, ['node-runtime'], 'str_ptr_4', '0x15a20a0', 'rodata', ['0x4683d5', '0x4683d5', '0x4683de', '0x457e20'],
     'Rule-4 pointer-only 32-byte .data.rel.ro (str_ptr_4) for 0x15a20a0 (0x6400200)'),
    (0x6449420, 8, ['node-runtime'], 'local_key', '0x2ae1690', 'text', ['0x2a92bc0'],
     'Rule-4 pointer-only 8-byte .data.rel.ro (local_key) for 0x2ae1690 (0x6449420)'),
    (0x644b090, 24, ['node-runtime'], 'str_ptr_3', '0x2accee0', 'rodata', ['0x60582b', '0x60583c', '0x605853'],
     'Rule-4 pointer-only 24-byte .data.rel.ro (str_ptr_3) for 0x2accee0 (0x644b090)'),
    (0x649e448, 336, ['node-runtime'], 'fn_ptr_42', '0x5a35f50', 'text', ['0x4ecde40', '0x4ecdcb0', '0x4ecdf10', '0x4ecdf60', '0x4ece100', '0x4ecdee0', '0x4ecddc0', '0x4ecdc50', '0x4ecdf40', '0x4ece020', '0x4ece1a0', '0x4ecdee0', '0x4ecdd70', '0x4ecdc60', '0x4ecdf00', '0x4ece050', '0x4ece150', '0x4ecdee0', '0x4ecdcc0', '0x4ecdca0', '0x4ecdf30', '0x4ecdfc0', '0x4ece0b0', '0x4ecdee0', '0x4ecde90', '0x4ecdc70', '0x4ecdf50', '0x4ecdf90', '0x4ece0b0', '0x4ecdee0', '0x4ecdd70', '0x4ecdc90', '0x4ecdef0', '0x4ece080', '0x4ece150', '0x4ecdee0', '0x4ecdd30', '0x4ecdc80', '0x4ecdf20', '0x4ecdff0', '0x4ece0b0', '0x4ecdee0'],
     'Rule-4 pointer-only 336-byte .data.rel.ro (fn_ptr_42) for 0x5a35f50 (0x649e448)'),
    (0x64a2048, 32, ['node-runtime'], 'str_ptr_4', '0x50d96c0', 'rodata', ['0x4683d5', '0x4683d5', '0x4683de', '0x457e20'],
     'Rule-4 pointer-only 32-byte .data.rel.ro (str_ptr_4) for 0x50d96c0 (0x64a2048)'),
    (0x64b7070, 8, ['node-runtime'], 'local_key', '0x4fc0160', 'text', ['0x5a398a0'],
     'Rule-4 pointer-only 8-byte .data.rel.ro (local_key) for 0x4fc0160 (0x64b7070)'),
    (0x64bb230, 32, ['node-runtime'], 'str_ptr_4', '0x5a35f50', 'rodata', ['0x4683d5', '0x4683d5', '0x4683de', '0x457e20'],
     'Rule-4 pointer-only 32-byte .data.rel.ro (str_ptr_4) for 0x5a35f50 (0x64bb230)'),
    (0x64c65e0, 8, ['node-runtime'], 'local_key', '0x2ae1690', 'text', ['0x5cf1960'],
     'Rule-4 pointer-only 8-byte .data.rel.ro (local_key) for 0x2ae1690 (0x64c65e0)'),
    (0x64c6ef8, 32, ['node-runtime'], 'fn_ptr_4', '0x2ae1690', 'text', ['0x5cfdce0', '0x5cfd8c0', '0x5cfd600', '0x5cfd5e0'],
     'Rule-4 pointer-only 32-byte .data.rel.ro (fn_ptr_4) for 0x2ae1690 (0x64c6ef8)'),
]


def check(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(f"FAIL: {msg}")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def read_repo_json(root: Path, rel: str) -> dict:
    p = root / rel
    if p.is_file():
        return json.loads(p.read_text(encoding="utf-8"))
    r = subprocess.run(
        ["git", "-C", str(root), "show", f"HEAD:{rel}"],
        capture_output=True, text=True,
    )
    check(r.returncode == 0, f"missing shard {rel} on disk and in git HEAD")
    return json.loads(r.stdout)


def parse_node(root: Path):
    raw = (root / TARGET_REL).read_bytes()
    check(sha256_bytes(raw) == TARGET_SHA256, "target SHA-256 mismatch")
    e_shoff, = struct.unpack_from("<Q", raw, 40)
    e_shent, e_shnum, e_shstr = struct.unpack_from("<HHH", raw, 58)
    shstr_off = struct.unpack_from("<Q", raw, e_shoff + e_shstr * e_shent + 24)[0]
    secs = {}
    for i in range(e_shnum):
        o = e_shoff + i * e_shent
        no, _stype, _flags, va, fo, sz = struct.unpack_from("<IIQQQQ", raw, o)
        nm = raw[shstr_off + no : raw.index(b"\0", shstr_off + no)].decode("ascii", "replace")
        secs[nm] = dict(address=va, offset=fo, size=sz)
    rela_dyn = {}
    rd = secs[".rela.dyn"]
    for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", raw, pos)
        rela_dyn[r_off] = (r_info & 0xFFFFFFFF, r_add)
    eh_hdr = secs[".eh_frame_hdr"]
    hdr_off, hdr_va = eh_hdr["offset"], eh_hdr["address"]
    _, fde_count = struct.unpack_from("<iI", raw, hdr_off + 4)
    fde_starts = set()
    for idx in range(fde_count):
        init_rel, = struct.unpack_from("<i", raw, hdr_off + 12 + idx * 8)
        fde_starts.add(hdr_va + init_rel)
    return raw, secs, rela_dyn, fde_starts


class ElfObj:
    def __init__(self, data: bytes):
        self.data = data
        shoff, = struct.unpack_from("<Q", data, 40)
        shent, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
        self.sh = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shent) for i in range(shnum)]
        shstr = self.sec_bytes(shstrndx)
        self.names = [shstr[s[0] : shstr.index(b"\0", s[0])].decode("utf-8", "replace") for s in self.sh]

    def sec_bytes(self, idx: int) -> bytes:
        s = self.sh[idx]
        return b"\0" * s[5] if s[1] == 8 else self.data[s[4] : s[4] + s[5]]

    def sym_key(self, sym_idx: int) -> tuple:
        for idx, s in enumerate(self.sh):
            if s[1] == 2:
                raw = self.sec_bytes(idx)
                _sn, _si, _so, st_shndx, st_value, _ss = struct.unpack_from("<IBBHQQ", raw, sym_idx * 24)
                return (st_shndx, st_value)
        return (sym_idx, 0)

    def relas_for(self, sec_idx: int) -> list:
        out = []
        for idx, s in enumerate(self.sh):
            if s[1] == 4 and s[7] == sec_idx:
                raw = self.sec_bytes(idx)
                for j in range(0, len(raw), 24):
                    r_off, r_info, r_add = struct.unpack_from("<QQq", raw, j)
                    out.append((r_off, r_info >> 32, r_info & 0xFFFFFFFF, r_add))
        return out


def find_rustc() -> str:
    env_rustc = os.environ.get("RUSTC")
    if env_rustc and Path(env_rustc).is_file():
        return env_rustc
    home = Path.home()
    for triple in ("x86_64-unknown-linux-gnu", "aarch64-apple-darwin"):
        cand = home / f".rustup/toolchains/1.95.0-{triple}/bin/rustc"
        if cand.is_file():
            return str(cand)
    r = shutil.which("rustc")
    check(r is not None, "rustc 1.95.0 not found")
    return r


def compile_suite(rustc: str, label: str) -> dict:
    out = {}
    with tempfile.TemporaryDirectory(prefix=f"w5h_data_{label}_") as td:
        td_p = Path(td)
        cargo_home = td_p / "cargo_home"
        cargo_home.mkdir()
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(td_p),
            "CARGO_HOME": str(cargo_home),
            "RUSTUP_TOOLCHAIN": "1.95.0",
        }
        if "RUSTUP_HOME" in os.environ:
            env["RUSTUP_HOME"] = os.environ["RUSTUP_HOME"]
        else:
            default_rustup = Path.home() / ".rustup"
            if default_rustup.is_dir():
                env["RUSTUP_HOME"] = str(default_rustup)

        src_o = td_p / "src.o"
        r = subprocess.run(
            [rustc, *RUSTC_FLAGS, "--crate-name=data_closure_w5h", str(HERE / "src.rs"), "-o", str(src_o)],
            cwd=td_p, env=env, capture_output=True, text=True,
        )
        check(r.returncode == 0, f"rustc src.rs ({label}) failed: {r.stderr[-1000:]}")
        out["src"] = src_o.read_bytes()

        ldir = td_p / "dir_loc"
        ldir.mkdir()
        lrs = ldir / "abci_state_info_handler.rs"
        lrs.write_bytes((HERE / "loc_abci_state_info_handler.rs").read_bytes())
        lo = td_p / "loc_abci_state_info_handler.o"
        r = subprocess.run(
            [
                rustc, *RUSTC_FLAGS,
                f"--remap-path-prefix={ldir}=info_server/src",
                "--crate-name=loc_abci_state_info_handler", str(lrs), "-o", str(lo),
            ],
            cwd=td_p, env=env, capture_output=True, text=True,
        )
        check(r.returncode == 0, f"rustc loc_abci_state_info_handler.rs ({label}) failed: {r.stderr[-1000:]}")
        out["loc_abci_state_info_handler"] = lo.read_bytes()

        check(not (cargo_home / "registry").exists(), f"offline build ({label}) touched cargo registry")
    return out


def rebuild_objects(root: Path = ROOT):
    raw, secs, rela_dyn, _fde_starts = parse_node(root)
    rustc = find_rustc()
    ver = subprocess.check_output([rustc, "--version"], text=True).strip()
    check("1.95.0" in ver, f"expected rustc 1.95.0, got {ver}")

    objs_a = compile_suite(rustc, "passA")
    objs_b = compile_suite(rustc, "passB")
    check(objs_a == objs_b, "non-deterministic rustc 1.95.0 build: pass A != pass B")
    obj_shas = {k: sha256_bytes(v) for k, v in sorted(objs_a.items())}

    obj_src = ElfObj(objs_a["src"])
    obj_loc = ElfObj(objs_a["loc_abci_state_info_handler"])

    src_ro = [(nm, obj_src.sec_bytes(i), obj_src.relas_for(i)) for i, nm in enumerate(obj_src.names) if nm.startswith(".rodata")]
    src_relro = [(nm, obj_src.sec_bytes(i), obj_src.relas_for(i)) for i, nm in enumerate(obj_src.names) if nm.startswith(".data.rel.ro")]
    src_data = [(nm, obj_src.sec_bytes(i), obj_src.relas_for(i)) for i, nm in enumerate(obj_src.names) if nm.startswith(".data.") and not nm.startswith(".data.rel.ro")]

    compiled_jt_classes = {}
    compiled_rel_lut_classes = {}
    for nm, sb, rels in src_ro:
        if len(sb) > 0 and len(sb) % 4 == 0 and len(rels) == len(sb) // 4:
            keys = []
            for ro_o, sym, _rt, ra in sorted(rels):
                shndx, sval = obj_src.sym_key(sym)
                keys.append((shndx, sval + ra - ro_o))
            uniq = {}
            cls = tuple(uniq.setdefault(k, len(uniq)) for k in keys)
            if "switch.table" in nm:
                compiled_rel_lut_classes[cls] = nm
            else:
                compiled_jt_classes[cls] = nm

    relro_index = {}
    for nm, sb, rels in src_relro:
        offs = tuple(sorted(r[0] for r in rels))
        relro_index.setdefault((len(sb), offs, sb), nm)

    data_index = {}
    for nm, sb, rels in src_data:
        offs = tuple(sorted(r[0] for r in rels))
        data_index.setdefault((len(sb), offs, sb), nm)

    vt_map = {}
    for vk, sz, offs, t_sz, t_al in VT_CONFIG:
        wb = struct.pack("<QQQ", 0, t_sz, t_al) + b"\x00" * (sz - 24)
        nm = relro_index.get((sz, offs, wb))
        check(nm is not None, f"src.o missing vtable {vk}")
        vt_map[vk] = (wb, nm)

    ptr_shape_secs = {}
    for sk, sz, offs in PTR_SHAPE_CONFIG:
        nm = relro_index.get((sz, offs, b"\x00" * sz))
        check(nm is not None, f"src.o missing pointer-only shape {sk} ({sz} B)")
        ptr_shape_secs[sk] = nm

    lazy16_want = b"\x00" * 8 + struct.pack("<Q", 3)
    lazy16_sec = data_index.get((16, (0,), lazy16_want))
    check(lazy16_sec is not None, "src.o missing 16-byte .data LazyLock<[u8; 8]>")

    lazy32_want = b"\x00" * 24 + struct.pack("<Q", 3)
    lazy32_sec = data_index.get((32, (0,), lazy32_want))
    check(lazy32_sec is not None, "src.o missing 32-byte .data LazyLock<[u8; 24]>")

    loc_map = {}
    for lkey, llc in LOC_TARGETS:
        hit = None
        for i, nm in enumerate(obj_loc.names):
            if nm.startswith(".data.rel.ro") and obj_loc.sh[i][5] == 24:
                sb = obj_loc.sec_bytes(i)
                rels = obj_loc.relas_for(i)
                if len(rels) == 1 and rels[0][0] == 0 and struct.unpack_from("<QII", sb, 8) == llc:
                    hit = (sb, nm, "loc_abci_state_info_handler.rs")
                    break
        check(hit is not None, f"loc_abci_state_info_handler.o missing Location{llc}")
        loc_map[lkey] = hit

    data_bin = bytearray()
    records = []
    shard_windows = []

    for idx, (va, size, sec_nm, comp_nm, kind, ref_fn, label, extra) in enumerate(SHARD_SPECS):
        rec_id = f"node115-w5h-data-{comp_nm}-{va:x}"
        sec = secs[sec_nm]
        off = sec["offset"] + (va - sec["address"])
        tgt = raw[off : off + size]

        rec_extra = {}
        relocs = None
        src_file = "src.rs"
        if kind == "rodata_lit":
            needle = extra["needle"]
            check(len(needle) == size, f"size mismatch for {va:#x}")
            hit_sec = next((nm for nm, sb, _ in src_ro if needle in sb), None)
            check(hit_sec is not None, f"src.o .rodata missing {va:#x}: {needle[:60]!r}")
            comp = needle
            compiled_sec = hit_sec
            if "covered_addresses" in extra:
                rec_extra["covered_addresses"] = extra["covered_addresses"]
            if extra.get("pointer_reached"):
                rec_extra["pointer_reached"] = True
        elif kind == "jump_table":
            cls = extra["classes"]
            check(cls in compiled_jt_classes, f"src.o missing jump table class {len(cls)}/{len(set(cls))} for {va:#x}")
            fn_va = int(ref_fn, 0)
            bos = extra["block_offsets"]
            check(len(bos) * 4 == size, f"jt size mismatch for {va:#x}")
            comp = b"".join(struct.pack("<i", fn_va + bo - va) for bo in bos)
            compiled_sec = compiled_jt_classes[cls]
            rec_extra["jump_table_classes"] = list(cls)
            rec_extra["jump_table_block_offsets"] = bos
        elif kind == "rel_lut":
            cls = extra["classes"]
            check(cls in compiled_rel_lut_classes, f"src.o missing relative LUT class {cls} for {va:#x}")
            t_addrs = extra["target_addrs"]
            check(len(t_addrs) * 4 == size, f"rel_lut size mismatch for {va:#x}")
            comp = b"".join(struct.pack("<i", ta - va) for ta in t_addrs)
            compiled_sec = compiled_rel_lut_classes[cls]
            rec_extra["rel_lut_classes"] = list(cls)
            rec_extra["rel_lut_targets"] = [f"{ta:#x}" for ta in t_addrs]
        elif kind == "relro_str_slice":
            wb = struct.pack("<QQ", 0, extra["str_len"])
            nm = relro_index.get((16, (0,), wb))
            check(nm is not None, f"src.o missing &'static str fat pointer len={extra['str_len']} for {va:#x}")
            comp, compiled_sec = wb, nm
            relocs = extra["relocs"]
        elif kind == "relro_loc":
            comp, compiled_sec, src_file = loc_map[extra["loc_key"]]
            relocs = extra["relocs"]
        elif kind == "relro_vtable":
            comp, compiled_sec = vt_map[extra["vtable_key"]]
            relocs = extra["relocs"]
        elif kind == "data_lazylock_16":
            comp, compiled_sec = lazy16_want, lazy16_sec
            relocs = extra["relocs"]
            rec_extra["covered_addresses"] = extra["covered_addresses"]
        elif kind == "data_lazylock_32":
            comp, compiled_sec = lazy32_want, lazy32_sec
            relocs = extra["relocs"]
        else:
            raise ValueError(f"unknown kind {kind}")

        check(len(comp) == size and comp == tgt, f"compiled bytes differ from node #115 at {va:#x}")
        data_offset = len(data_bin)
        data_bin.extend(comp)
        comp_sha = sha256_bytes(comp)
        tgt_sha = sha256_bytes(tgt)

        rec = {
            "id": rec_id,
            "component": comp_nm,
            "section": sec_nm,
            "address": va,
            "end": va + size,
            "size": size,
            "label": label,
            "referencing_function": ref_fn,
            "source_file": src_file,
            "compiled_section": compiled_sec,
            "data_offset": data_offset,
            "target_body_sha256": tgt_sha,
            "source_body_sha256": comp_sha,
            "relocations": relocs,
            **rec_extra,
        }
        records.append(rec)

        shard_win = {
            "id": rec_id,
            "target": "node115",
            "component": comp_nm,
            "label": label,
            "section": sec_nm,
            "address": va,
            "size": size,
            "target_body_sha256": tgt_sha,
            "source": {
                "path": DATA_BIN_REL,
                "encoding": "binary",
                "offset": data_offset,
                "length": size,
                "body_sha256": comp_sha,
            },
            "source_kind": SOURCE_KIND,
            "boundary_basis": BOUNDARY_BASIS,
            "evidence": RECORDS_REL,
            "relocations": (
                {"path": RECORDS_REL, "pointer": ["records", idx, "relocations"]}
                if relocs is not None
                else None
            ),
        }
        shard_windows.append(shard_win)

    pointer_only_records = []
    for va, size, comps, shape_kind, ref_fn, target_kind, targets_hex, label in POINTER_ONLY_SPECS:
        targets = [int(x, 0) for x in targets_hex]
        sec = secs[".data.rel.ro"]
        off = sec["offset"] + (va - sec["address"])
        tgt = raw[off : off + size]
        check(len(targets) * 8 == size and tgt == b"\x00" * size, f"pointer-only mismatch at {va:#x}")
        relocs = []
        for slot_idx, tva in enumerate(targets):
            ro_s = slot_idx * 8
            check(rela_dyn.get(va + ro_s) == (R_X86_64_RELATIVE, tva), f"pointer-only .rela.dyn mismatch at {va + ro_s:#x}")
            relocs.append({"offset": ro_s, "width": 8, "kind": R_X86_64_RELATIVE, "addend": tva})
        pointer_only_records.append({
            "id": f"node115-w5h-ptronly-{va:x}",
            "components": comps,
            "section": ".data.rel.ro",
            "address": va,
            "end": va + size,
            "size": size,
            "shape_kind": shape_kind,
            "target_kind": target_kind,
            "label": label,
            "referencing_function": ref_fn,
            "source_file": "src.rs",
            "compiled_section": ptr_shape_secs[shape_kind],
            "target_body_sha256": sha256_bytes(tgt),
            "relocations": relocs,
            "exclusion_reason": (
                f"All {size} bytes ({len(relocs)} x 8 B slots) are covered by R_X86_64_RELATIVE "
                "relocations (0 non-relocation bytes); tools/byte_progress.py "
                "(`len(masks) < len(target)`) excludes pointer-only tables from "
                "research/data-windows/*.json."
            ),
        })

    per_component = {}
    for r in records:
        c = r["component"]
        per_component.setdefault(c, {"objects": 0, "bytes": 0, "direct_refs": 0, "pointer_reached": 0})
        per_component[c]["objects"] += 1
        per_component[c]["bytes"] += r["size"]
        if r.get("pointer_reached"):
            per_component[c]["pointer_reached"] += 1
        else:
            per_component[c]["direct_refs"] += len(r.get("covered_addresses", [r["address"]]))

    shard_reloc_slots = sum(len(r["relocations"] or []) for r in records)
    records_doc = {
        "schema_version": 1,
        "target": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "components": ["node-runtime"],
        "rustc": ver,
        "rustc_flags": RUSTC_FLAGS,
        "dual_clean_build_obj_sha256": obj_shas,
        "total_objects": len(records),
        "total_bytes": len(data_bin),
        "total_direct_refs": sum(v["direct_refs"] for v in per_component.values()),
        "total_pointer_reached": sum(v["pointer_reached"] for v in per_component.values()),
        "shard_reloc_slots": shard_reloc_slots,
        "per_component": per_component,
        "pointer_only_objects": len(pointer_only_records),
        "pointer_only_bytes": sum(r["size"] for r in pointer_only_records),
        "pointer_only_reloc_slots": sum(len(r["relocations"]) for r in pointer_only_records),
        "records": records,
        "pointer_only_records": pointer_only_records,
    }
    shard_doc = {
        "schema_version": 1,
        "windows": [],
        "data_windows": shard_windows,
    }
    offline_lines = [
        f"rustc_version: {ver}",
        f"rustc_flags: {' '.join(RUSTC_FLAGS)}",
        f"compiled_units: {len(obj_shas)}",
    ]
    for k, h in sorted(obj_shas.items()):
        offline_lines.append(f"unit_{k}_pass_a_eq_b_sha256: {h}")
    offline_lines.extend([
        "dual_build_equal: true",
        "cargo_registry_touched: false",
        "captured_binaries_executed: false",
        f"shard_objects: {len(records)}",
        f"shard_bytes: {len(data_bin)}",
        f"covered_direct_refs: {records_doc['total_direct_refs']}",
        f"pointer_reached_objects: {records_doc['total_pointer_reached']}",
        f"shard_reloc_slots: {shard_reloc_slots}",
        f"pointer_only_objects: {len(pointer_only_records)}",
        f"pointer_only_bytes: {records_doc['pointer_only_bytes']}",
        f"pointer_only_reloc_slots: {records_doc['pointer_only_reloc_slots']}",
    ])
    return bytes(data_bin), records_doc, shard_doc, "\n".join(offline_lines) + "\n"


def merge_spans(spans: list) -> list:
    s_sorted = sorted(spans)
    merged = []
    for s, e in s_sorted:
        if merged and s <= merged[-1][1]:
            if e > merged[-1][1]:
                merged[-1] = (merged[-1][0], e)
        else:
            merged.append((s, e))
    return merged


def span_contains(merged_spans: list, va: int) -> bool:
    lo, hi = 0, len(merged_spans) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        s, e = merged_spans[mid]
        if va < s: hi = mid - 1
        elif va >= e: lo = mid + 1
        else: return True
    return False


def build_verify_ctx(root: Path = ROOT) -> dict:
    raw, secs, rela_dyn, fde_starts = parse_node(root)
    dw = json.loads((root / "research/data-windows.json").read_text(encoding="utf-8"))
    other_spans = []
    for w in dw.get("data_windows", []):
        if w.get("target") in (None, "node115"):
            s = int(w["address"], 0) if isinstance(w["address"], str) else int(w["address"])
            other_spans.append((s, s + int(w["size"])))
    for sp in dw.get("shards", []):
        if sp == SHARD_REL:
            continue
        sd = read_repo_json(root, sp)
        for w in sd.get("data_windows", []) + sd.get("windows", []):
            if w.get("target") in (None, "node115") and "address" in w and "size" in w:
                s = int(w["address"], 0) if isinstance(w["address"], str) else int(w["address"])
                other_spans.append((s, s + int(w["size"])))
    return dict(
        raw=raw, secs=secs, rela_dyn=rela_dyn,
        fde_starts=fde_starts, dw=dw, other_spans=merge_spans(other_spans),
    )


def verify_all(
    root: Path = ROOT,
    *,
    ctx=None,
    flip_idx=None,
    bad_addend_idx=None,
    drop_reloc_idx=None,
    bad_jt_idx=None,
    bad_lut_idx=None,
    bad_ptronly_idx=None,
    inject_ptronly_in_shard=False,
    inject_overlap_va=None,
):
    if ctx is None:
        ctx = build_verify_ctx(root)
    raw, secs, rela_dyn = ctx["raw"], ctx["secs"], ctx["rela_dyn"]
    fde_starts = ctx["fde_starts"]
    dw, other_spans = ctx["dw"], ctx["other_spans"]

    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    data_bin = (HERE / "data.bin").read_bytes()
    shard = json.loads((root / SHARD_REL).read_text(encoding="utf-8"))
    recs = doc["records"]
    wins = list(shard["data_windows"])
    ptr_recs = doc["pointer_only_records"]

    check(doc["target_sha256"] == TARGET_SHA256, "records target_sha256 mismatch")
    check(len(recs) == len(SHARD_SPECS) and len(wins) == len(SHARD_SPECS),
          f"expected {len(SHARD_SPECS)} records/windows, got {len(recs)}/{len(wins)}")
    check(len(ptr_recs) == len(POINTER_ONLY_SPECS),
          f"expected {len(POINTER_ONLY_SPECS)} pointer-only records, got {len(ptr_recs)}")
    check(len(data_bin) == doc["total_bytes"], "data.bin length mismatch")

    all_data_spans = merge_spans(
        list(other_spans) + [(int(r["address"]), int(r["address"]) + int(r["size"])) for r in recs]
    )
    text_s = secs[".text"]

    if inject_ptronly_in_shard:
        pr0 = ptr_recs[0]
        bad_rec = dict(pr0, data_offset=0, source_body_sha256=pr0["target_body_sha256"])
        bad_win = {
            "id": pr0["id"],
            "target": "node115",
            "component": pr0["components"][0],
            "label": pr0["label"],
            "section": pr0["section"],
            "address": pr0["address"],
            "size": pr0["size"],
            "target_body_sha256": pr0["target_body_sha256"],
            "source": {
                "path": DATA_BIN_REL,
                "encoding": "binary",
                "offset": 0,
                "length": pr0["size"],
                "body_sha256": pr0["target_body_sha256"],
            },
            "relocations": {"path": RECORDS_REL, "pointer": ["pointer_only_records", 0, "relocations"]},
        }
        recs = list(recs) + [bad_rec]
        wins = wins + [bad_win]

    new_spans = []
    shard_reloc_slots = 0
    for idx, (rec, w) in enumerate(zip(recs, wins)):
        va, sz, sec_nm = int(rec["address"]), int(rec["size"]), rec["section"]
        if inject_overlap_va is not None and idx == 0:
            va = inject_overlap_va
        check(
            w["id"] == rec["id"]
            and w["target"] == "node115"
            and w["section"] == sec_nm
            and int(w["address"]) == int(rec["address"])
            and int(w["size"]) == sz,
            f"shard/record mismatch at {idx}",
        )
        sec = secs[sec_nm]
        off = sec["offset"] + (int(rec["address"]) - sec["address"])
        tgt = raw[off : off + sz]
        if inject_ptronly_in_shard and idx == len(recs) - 1:
            src = bytearray(b"\x00" * sz)
        else:
            src_off = int(rec["data_offset"])
            check(
                w["source"]["path"] == DATA_BIN_REL
                and w["source"]["offset"] == src_off
                and w["source"]["length"] == sz,
                f"bad source descriptor at {idx}",
            )
            src = bytearray(data_bin[src_off : src_off + sz])
        if flip_idx == idx:
            flip_pos = (sz - 8) if sec_nm == ".data" else (8 if sec_nm == ".data.rel.ro" else (sz - 1))
            src[flip_pos] ^= 1
        check(sha256_bytes(tgt) == rec["target_body_sha256"], f"target sha mismatch at {va:#x}")
        check(w["target_body_sha256"] == rec["target_body_sha256"], f"shard target sha mismatch at {va:#x}")
        check(w["source"]["body_sha256"] == rec["source_body_sha256"], f"shard source sha mismatch at {va:#x}")

        relocs = list(rec["relocations"] or [])
        if drop_reloc_idx == idx:
            relocs = relocs[:-1]
        if bad_addend_idx == idx and relocs:
            relocs = [dict(relocs[0], addend=relocs[0]["addend"] + 1)] + relocs[1:]

        if sec_nm in (".data.rel.ro", ".data"):
            check(len(relocs) > 0, f"missing relocations for {sec_nm} {va:#x}")
            if not (inject_ptronly_in_shard and idx == len(recs) - 1):
                check(
                    w["relocations"] == {"path": RECORDS_REL, "pointer": ["records", idx, "relocations"]},
                    f"bad shard relocations pointer at {idx}",
                )
            mask = set()
            for r in relocs:
                ro_off, rw, rk, ra = r["offset"], r["width"], r["kind"], r["addend"]
                check(
                    rw == 8 and rk == R_X86_64_RELATIVE and ro_off % 8 == 0 and 0 <= ro_off and ro_off + 8 <= sz,
                    f"bad reloc {va:#x}+{ro_off}",
                )
                check(bytes(src[ro_off : ro_off + 8]) == b"\x00" * 8, f"non-zero slot in source {va:#x}+{ro_off}")
                check(bytes(tgt[ro_off : ro_off + 8]) == b"\x00" * 8, f"non-zero slot in target {va:#x}+{ro_off}")
                check(rela_dyn.get(va + ro_off) == (R_X86_64_RELATIVE, ra), f".rela.dyn mismatch at {va + ro_off:#x}")
                if text_s["address"] <= ra < text_s["address"] + text_s["size"]:
                    check(ra in fde_starts, f".text target {ra:#x} at {va:#x} not an .eh_frame_hdr FDE start")
                else:
                    check(span_contains(all_data_spans, ra), f"data target {ra:#x} at {va:#x} not covered")
                mask.update(range(ro_off, ro_off + 8))
                shard_reloc_slots += 1
            check(len(mask) < sz, f"Rule 4 violation: data-window {va:#x} has 0 non-relocation bytes")
            for k in range(sz):
                if k not in mask:
                    check(src[k] == tgt[k], f"non-reloc byte diff at {va:#x}+{k}")
            for p in range(va, va + sz, 8):
                if p in rela_dyn:
                    check((p - va) in mask, f"unrecorded .rela.dyn slot at {p:#x}")
        else:
            check(w["relocations"] is None, f"unexpected relocations on {sec_nm} {va:#x}")
            check(bytes(src) == tgt, f"raw byte diff at {va:#x}")
            if "jump_table_block_offsets" in rec:
                fn_va = int(rec["referencing_function"], 0)
                joffs = list(rec["jump_table_block_offsets"])
                if bad_jt_idx == idx:
                    joffs[0] += 1
                check(len(joffs) * 4 == sz, f"jt count mismatch at {va:#x}")
                for k, bo in enumerate(joffs):
                    nv, = struct.unpack_from("<i", tgt, k * 4)
                    check(fn_va + bo - va == nv, f"jt entry mismatch at {va:#x}+{k * 4}")
            if "rel_lut_targets" in rec:
                t_addrs = [int(x, 0) for x in rec["rel_lut_targets"]]
                if bad_lut_idx == idx:
                    t_addrs[0] += 1
                check(len(t_addrs) * 4 == sz, f"rel_lut count mismatch at {va:#x}")
                for k, ta in enumerate(t_addrs):
                    nv, = struct.unpack_from("<i", tgt, k * 4)
                    check(ta - va == nv, f"rel_lut entry mismatch at {va:#x}+{k * 4}")
                    check(span_contains(all_data_spans, ta), f"rel_lut target {ta:#x} not covered")
        new_spans.append((va, va + sz))

    shard_addrs = {int(w["address"]) for w in wins}
    ptronly_slots = 0
    for pidx, pr in enumerate(ptr_recs):
        va, sz, sec_nm = int(pr["address"]), int(pr["size"]), pr["section"]
        check(sec_nm == ".data.rel.ro" and sz > 0 and sz % 8 == 0, f"bad pointer-only record {va:#x}")
        check(va not in shard_addrs, f"pointer-only VA {va:#x} must NOT be in shard")
        sec = secs[sec_nm]
        off = sec["offset"] + (va - sec["address"])
        tgt = raw[off : off + sz]
        check(tgt == b"\x00" * sz and sha256_bytes(tgt) == pr["target_body_sha256"],
              f"pointer-only target bytes mismatch at {va:#x}")
        relocs = list(pr["relocations"])
        check(len(relocs) * 8 == sz, f"pointer-only reloc count != size/8 at {va:#x}")
        for ridx, r0 in enumerate(relocs):
            r = dict(r0)
            if bad_ptronly_idx == pidx and ridx == 0:
                r["addend"] += 1
            check(
                r["offset"] == ridx * 8 and r["width"] == 8 and r["kind"] == R_X86_64_RELATIVE,
                f"bad pointer-only reloc shape {va:#x}+{ridx * 8}",
            )
            check(
                rela_dyn.get(va + r["offset"]) == (R_X86_64_RELATIVE, r["addend"]),
                f"pointer-only .rela.dyn mismatch at {va + r['offset']:#x}",
            )
            if pr["target_kind"] == "text":
                check(r["addend"] in fde_starts, f"pointer-only .text target {r['addend']:#x} at {va:#x} not an FDE start")
            else:
                check(span_contains(all_data_spans, r["addend"]), f"pointer-only data target {r['addend']:#x} at {va:#x} not covered")
            ptronly_slots += 1
        new_spans.append((va, va + sz))

    if SHARD_REL in dw.get("shards", []):
        check(dw["evidence_sha256"].get(SHARD_REL) == sha256_bytes((root / SHARD_REL).read_bytes()), "shard sha256 mismatch")
        check(dw["evidence_sha256"].get(DATA_BIN_REL) == sha256_bytes(data_bin), "data.bin sha256 mismatch")
        check(dw["evidence_sha256"].get(RECORDS_REL) == sha256_bytes((HERE / "records.json").read_bytes()), "records.json sha256 mismatch")

    new_spans.sort()
    for i in range(1, len(new_spans)):
        check(new_spans[i][0] >= new_spans[i - 1][1], f"internal overlap {new_spans[i - 1]} vs {new_spans[i]}")
    j = 0
    for ns, ne in new_spans:
        while j < len(other_spans) and other_spans[j][1] <= ns:
            j += 1
        if j < len(other_spans) and other_spans[j][0] < ne:
            os_, oe = other_spans[j]
            raise ValueError(f"FAIL: overlap with existing data window [{ns:#x},{ne:#x}) vs [{os_:#x},{oe:#x})")

    return len(recs), len(data_bin), shard_reloc_slots, len(ptr_recs), ptronly_slots


def register_shard(root: Path = ROOT) -> None:
    dw_path = root / "research/data-windows.json"
    dw = json.loads(dw_path.read_text(encoding="utf-8"))
    if SHARD_REL not in dw["shards"]:
        dw["shards"].append(SHARD_REL)
    dw["evidence_sha256"][SHARD_REL] = sha256_bytes((root / SHARD_REL).read_bytes())
    dw["evidence_sha256"][DATA_BIN_REL] = sha256_bytes((HERE / "data.bin").read_bytes())
    dw["evidence_sha256"][RECORDS_REL] = sha256_bytes((HERE / "records.json").read_bytes())
    dw_path.write_text(json.dumps(dw, indent=2) + "\n", encoding="utf-8")


def self_test(root: Path = ROOT):
    ctx = build_verify_ctx(root)
    n, nb, srel, nptr, prel = verify_all(root, ctx=ctx)
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    recs = doc["records"]
    str_i = next(i for i, r in enumerate(recs) if r["section"] == ".rodata" and "jump_table_block_offsets" not in r and "rel_lut_targets" not in r)
    jt_i = next(i for i, r in enumerate(recs) if "jump_table_block_offsets" in r)
    lut_i = next(i for i, r in enumerate(recs) if "rel_lut_targets" in r)
    rel_i = next(i for i, r in enumerate(recs) if r["section"] == ".data.rel.ro")
    dat_i = next(i for i, r in enumerate(recs) if r["section"] == ".data")
    existing_va = ctx["other_spans"][0][0]

    controls = [
        ("flip_rodata_literal", dict(flip_idx=str_i)),
        ("flip_rodata_jump_table", dict(flip_idx=jt_i)),
        ("flip_rodata_rel_lut", dict(flip_idx=lut_i)),
        ("flip_relro_non_reloc_byte", dict(flip_idx=rel_i)),
        ("flip_data_non_reloc_byte", dict(flip_idx=dat_i)),
        ("bad_rela_dyn_addend", dict(bad_addend_idx=rel_i)),
        ("drop_relro_reloc", dict(drop_reloc_idx=dat_i)),
        ("bad_jump_table_offset", dict(bad_jt_idx=jt_i)),
        ("bad_rel_lut_target", dict(bad_lut_idx=lut_i)),
        ("bad_pointer_only_addend", dict(bad_ptronly_idx=0)),
        ("rule4_reject_pointer_only_in_shard", dict(inject_ptronly_in_shard=True)),
        ("cross_shard_overlap", dict(inject_overlap_va=existing_va)),
    ]
    rejected = 0
    for name, kw in controls:
        try:
            verify_all(root, ctx=ctx, **kw)
        except ValueError:
            rejected += 1
        else:
            raise AssertionError(f"negative control {name} was NOT rejected!")
    print(
        f"SELF-TEST PASS: {n} shard data objects ({nb} B raw-equal, {srel} .rela.dyn slots) + "
        f"{nptr} Rule-4 pointer-only objects ({sum(r['size'] for r in doc['pointer_only_records'])} B, "
        f"{prel} .rela.dyn slots) [{n + nptr} total, {srel + prel} .rela.dyn slots audited, "
        f"0 overlaps, {rejected}/{len(controls)} negative controls rejected]"
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()

    if args.write:
        data_bin, records_doc, shard_doc, offline_log = rebuild_objects(ROOT)
        (HERE / "data.bin").write_bytes(data_bin)
        (HERE / "records.json").write_text(json.dumps(records_doc, indent=2) + "\n", encoding="utf-8")
        (HERE / "offline.log").write_text(offline_log, encoding="utf-8")
        (ROOT / SHARD_REL).write_text(json.dumps(shard_doc, indent=2) + "\n", encoding="utf-8")
        if args.register:
            register_shard(ROOT)
        print(
            f"WRITE PASS: {len(records_doc['records'])} shard objects ({len(data_bin)} B, "
            f"{records_doc['total_direct_refs']} direct refs + {records_doc['total_pointer_reached']} ptr-reached) + "
            f"{len(records_doc['pointer_only_records'])} pointer-only objects "
            f"({records_doc['pointer_only_bytes']} B, {records_doc['pointer_only_reloc_slots']} slots)"
        )
    elif args.rebuild:
        data_bin, records_doc, _shard_doc, _offline_log = rebuild_objects(ROOT)
        committed = (HERE / "data.bin").read_bytes()
        check(data_bin == committed, "rebuilt data.bin differs from committed data.bin")
        print(
            f"REBUILD PASS: dual clean offline rustc 1.95.0 builds reproduced all "
            f"{len(records_doc['records'])} shard objects ({len(data_bin)} B) + "
            f"{len(records_doc['pointer_only_records'])} pointer-only shapes bit-for-bit across "
            f"{len(records_doc['dual_clean_build_obj_sha256'])} compilation units"
        )
    elif args.register:
        register_shard(ROOT)
        print(f"REGISTER PASS: wired {SHARD_REL} into research/data-windows.json")

    if args.self_test:
        self_test(ROOT)
    elif not args.write or args.check:
        n, nb, srel, nptr, prel = verify_all(ROOT)
        print(
            f"CHECK PASS: {n} shard data objects ({nb} B raw-equal, {srel} .rela.dyn slots) + "
            f"{nptr} pointer-only objects ({prel} .rela.dyn slots, 0 overlaps)"
        )


if __name__ == "__main__":
    main()
