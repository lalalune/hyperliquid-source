#!/usr/bin/env python3
"""RE-002 #11363 node #115: Wave 5 Track B Part 6 (`exchange` #3919) data closure verifier (pure stdlib).

Static parsing only; never executes artifacts/node/115/hl-node.
Compiles clean `#![forbid(unsafe_code)]` Rust 1.95.0 probes (`src.rs` + `loc_hashbrown_raw.rs` +
`loc_hyper_evm.rs`) for `x86_64-unknown-linux-gnu` twice from scratch in isolated offline temporary
directories (proving pass A == pass B determinism) with zero Cargo, zero crates.io dependencies,
and zero target byte transplantation.

Usage:
  python3 -B verify.py --check               verify committed data.bin + records.json + shard
  python3 -B verify.py --self-test           --check plus 10 fail-closed negative controls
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
SHARD_REL = "research/data-windows/data-closure-w5f-115.json"
RECORDS_REL = "research/work-items/RE-002-i11363-data-closure-w5f-115/records.json"
DATA_BIN_REL = "research/work-items/RE-002-i11363-data-closure-w5f-115/data.bin"
R_X86_64_RELATIVE = 8
SOURCE_KIND = (
    "rustc 1.95.0 compiled object from committed clean-room Wave 5f data probes "
    "(src.rs + loc_hashbrown_raw.rs + loc_hyper_evm.rs, dual clean offline builds); "
    "jump-table & relative-LUT offsets verified against node #115; .data.rel.ro slots zeroed "
    "with .rela.dyn R_X86_64_RELATIVE audit"
)
BOUNDARY_BASIS = (
    "Complete compiled input section placed by RIP-relative relocation of an "
    "exchange binary-inventory function or pointer reached from one"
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

LOC_UNITS = [
    ("loc_hashbrown_raw", "loc_hashbrown_raw.rs", "mod.rs", "/home/ubuntu/hl/code_Mainnet/z_vendor/hashbrown-0.15.2/src/raw"),
    ("loc_hyper_evm", "loc_hyper_evm.rs", "hyper_evm.rs", "l1/src/evm"),
]

LOC_TARGETS = [
    ("loc_hashbrown_raw", "loc_hashbrown_raw", "loc_hashbrown_raw.rs", (69, 2505, 9)),
    ("loc_hyper_evm_120", "loc_hyper_evm", "loc_hyper_evm.rs", (23, 120, 17)),
    ("loc_hyper_evm_182", "loc_hyper_evm", "loc_hyper_evm.rs", (23, 182, 62)),
]

VT_CONFIG = [
    ('vt1_d0_s0_a1', 32, (24,), 0, 1),
    ('vt1_d1_s112_a16', 32, (0, 24), 112, 16),
]

PTR_SHAPE_CONFIG = [
    ("bytes_vtable_5", 40, (0, 8, 16, 24, 32)),
    ("str_ptr_4", 32, (0, 8, 16, 24)),
]

# Already compiled & registered in disjoint sibling Wave 5c (data-closure-w5c-115.json);
# verified directly against node #115 .rodata & loc_hyper_evm.o without duplicating the window.
SIBLING_WAVE5_RODATA = {
    0x43AD8A: b"l1/src/evm/hyper_evm.rs\x00",
}

SHARD_SPECS = [
    (0x434a84, 40, '.rodata', 'exchange', 'rodata_lit', '0x2c425d0',
     'format_args! template (0x434a84)',
     dict(needle=b'\x1fcan only change fee once every \xc0\x05 days\x00')),
    (0x43d137, 4, '.rodata', 'exchange', 'rodata_lit', '0x2c5cce0',
     'format_args! template (0x43d137)',
     dict(needle=b'\x01o\xc0\x00')),
    (0x4481b6, 32, '.rodata', 'exchange', 'rodata_lit', '0x2bdf8f0',
     'format_args! template (0x4481b6)',
     dict(needle=b'\x05spot=\xc0\n dust_sum=\xc0\n rel_diff=\xc0\x00')),
    (0x449f16, 6, '.rodata', 'exchange', 'rodata_lit', '0x4492f10',
     'format_args! template (0x449f16)',
     dict(needle=b'\x01{\xc0\x01}\x00')),
    (0x453890, 16, '.rodata', 'exchange', 'rodata_lit', '0x2bdf8f0',
     'f64 pair [0.35, 0.05] constant (0x453890)',
     dict(needle=b'ffffff\xd6?\x9a\x99\x99\x99\x99\x99\xa9?')),
    (0x453ce0, 16, '.rodata', 'exchange', 'rodata_lit', '0x2bdf8f0',
     'f64 pair [86400.0, 604800.0] constant (0x453ce0)',
     dict(needle=b'\x00\x00\x00\x00\x00\x18\xf5@\x00\x00\x00\x00\x00u"A')),
    (0x453d80, 16, '.rodata', 'exchange', 'rodata_lit', '0x2bdf8f0',
     "string literal 'reset_recent_ois' (0x453d80)",
     dict(needle=b'reset_recent_ois')),
    (0x454790, 16, '.rodata', 'exchange', 'rodata_lit', '0x448d7b0',
     '[u64; 2] constant [152, 152] (0x454790)',
     dict(needle=b'\x98\x00\x00\x00\x00\x00\x00\x00\x98\x00\x00\x00\x00\x00\x00\x00')),
    (0x4547a0, 16, '.rodata', 'exchange', 'rodata_lit', '0x448d7b0',
     '[u64; 2] constant [304, 304] (0x4547a0)',
     dict(needle=b'0\x01\x00\x00\x00\x00\x00\x000\x01\x00\x00\x00\x00\x00\x00')),
    (0x454ad0, 16, '.rodata', 'exchange', 'rodata_lit', '0x2c47660',
     '[u64; 2] constant [0, 44] (0x454ad0)',
     dict(needle=b'\x00\x00\x00\x00\x00\x00\x00\x00,\x00\x00\x00\x00\x00\x00\x00')),
    (0x4551a0, 16, '.rodata', 'exchange', 'rodata_lit', '0x2c5cce0',
     "string literal '1844674407370955' (0x4551a0)",
     dict(needle=b'1844674407370955')),
    (0x4551b0, 16, '.rodata', 'exchange', 'rodata_lit', '0x2c767d0',
     'f64 pair [100.0, 1000000.0] constant (0x4551b0)',
     dict(needle=b'\x00\x00\x00\x00\x00\x00Y@\x00\x00\x00\x00\x80\x84.A')),
    (0x4554f0, 16, '.rodata', 'exchange', 'rodata_lit', '0x2c71eb0',
     'f64 pair [0.03, 0.07] constant (0x4554f0)',
     dict(needle=b'\xb8\x1e\x85\xebQ\xb8\x9e?\xecQ\xb8\x1e\x85\xeb\xb1?')),
    (0x4564b0, 16, '.rodata', 'exchange', 'rodata_lit', '0x2c425d0',
     'f64 pair [60.0, 2592000.0] constant (0x4564b0)',
     dict(needle=b'\x00\x00\x00\x00\x00\x00N@\x00\x00\x00\x00\x80\xc6CA')),
    (0x456be0, 16, '.rodata', 'exchange', 'rodata_lit', '0x3c08a60',
     "string literal 'invalid question' (0x456be0)",
     dict(needle=b'invalid question')),
    (0x457b00, 32, '.rodata', 'exchange', 'rodata_lit', '0x543ef80',
     'pointer-reached [u64; 4] tier table B (0x457b00)',
     dict(needle=b'P\xc3\x00\x00\x00\x00\x00\x00\x00@\xe5\x9c0\x12\x00\x00\x00\xf2\x05*\x01\x00\x00\x00\x00@\xe5\x9c0\x12\x00\x00', pointer_reached=True)),
    (0x457d00, 32, '.rodata', 'exchange', 'rodata_lit', '0x543ef80',
     'pointer-reached [u64; 4] tier table A (0x457d00)',
     dict(needle=b'\xa0\x86\x01\x00\x00\x00\x00\x00\x00\xe4\x0bT\x02\x00\x00\x00\x00\xe4\x0bT\x02\x00\x00\x00\x00 =\x88y-\x00\x00', pointer_reached=True)),
    (0x457f00, 32, '.rodata', 'exchange', 'rodata_lit', '0x543ef80',
     'pointer-reached [u64; 4] tier table C (0x457f00)',
     dict(needle=b'@\r\x03\x00\x00\x00\x00\x00\x00 =\x88y-\x00\x00\x00\xe4\x0bT\x02\x00\x00\x00\x00 =\x88y-\x00\x00', pointer_reached=True)),
    (0x458280, 32, '.rodata', 'exchange', 'rodata_lit', '0x2c52d30',
     "string literal 'quote token price too far from 1' (0x458280)",
     dict(needle=b'quote token price too far from 1')),
    (0x458420, 32, '.rodata', 'exchange', 'rodata_lit', '0x2c01920',
     '[u64; 4] constant [0, 0, 0, 0xadde0000] covering 0x458420 & 0x458430 (0x458420)',
     dict(needle=b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xde\xad\x00\x00\x00\x00', covered_addresses=['0x458420', '0x458430'])),
    (0x458500, 32, '.rodata', 'exchange', 'rodata_lit', '0x3c0a180',
     "string literal 'too many outcomes deployed today' (0x458500)",
     dict(needle=b'too many outcomes deployed today')),
    (0x458e58, 8, '.rodata', 'exchange', 'rodata_lit', '0x2c71eb0',
     'f64 constant 365.25 (0x458e58)',
     dict(needle=b'\x00\x00\x00\x00\x00\xd4v@')),
    (0x4592e8, 8, '.rodata', 'exchange', 'rodata_lit', '0x2c71eb0',
     'f64 constant -8.5e-5 (0x4592e8)',
     dict(needle=b'\x80\x9fq\xe1@H\x16\xbf')),
    (0x459378, 8, '.rodata', 'exchange', 'rodata_lit', '0x36a09f0',
     'f64 constant 1e14 (0x459378)',
     dict(needle=b'\x00\x00\x90\x1e\xc4\xbc\xd6B')),
    (0x4593a8, 8, '.rodata', 'exchange', 'rodata_lit', '0x54a9c70',
     'f64 constant 120.0 (0x4593a8)',
     dict(needle=b'\x00\x00\x00\x00\x00\x00^@')),
    (0x4594a0, 8, '.rodata', 'exchange', 'rodata_lit', '0x2c3d6a0',
     'f64 constant 1e10 (0x4594a0)',
     dict(needle=b'\x00\x00\x00 _\xa0\x02B')),
    (0x459590, 8, '.rodata', 'exchange', 'rodata_lit', '0x518a280',
     "string literal 'statuses' (0x459590)",
     dict(needle=b'statuses')),
    (0x459a90, 8, '.rodata', 'exchange', 'rodata_lit', '0x55cf460',
     'f64 constant 15811200.0 (0x459a90)',
     dict(needle=b'\x00\x00\x00\x00P(nA')),
    (0x45a1e8, 4, '.rodata', 'exchange', 'rodata_lit', '0x2c4fe30',
     "string literal 'PURR' (0x45a1e8)",
     dict(needle=b'PURR')),
    (0x56d584, 900, '.rodata', 'exchange', 'jump_table', '0x1b1c130',
     'LLVM 225-entry relative switch jump table for 0x1b1c130 (0x56d584)',
     dict(classes=(0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 5, 0, 0, 6, 7, 8, 9, 9, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 9, 9, 9, 9, 10, 11, 12, 13, 14, 15, 16, 0), block_offsets=[165, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 265, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 5015, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 5607, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 165, 5596, 165, 165, 5665, 5459, 5428, 193, 193, 193, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 193, 193, 193, 193, 193, 5792, 5750, 5823, 5704, 5620, 5501, 5551, 165])),
    (0x56d908, 72, '.rodata', 'exchange', 'jump_table', '0x1b1c130',
     'LLVM 18-entry relative switch jump table for 0x1b1c130 (0x56d908)',
     dict(classes=(0, 1, 2, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 4, 5, 6, 7, 8), block_offsets=[226, 6036, 6101, 6136, 6136, 6136, 6136, 6136, 6136, 6136, 6136, 6136, 6136, 6162, 6172, 6026, 6081, 6091])),
    (0x56d950, 900, '.rodata', 'exchange', 'jump_table', '0x1b1c130',
     'LLVM 225-entry relative switch jump table for 0x1b1c130 (0x56d950)',
     dict(classes=(0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 5, 0, 0, 6, 7, 8, 9, 9, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 9, 9, 9, 9, 10, 11, 12, 13, 14, 15, 16, 0), block_offsets=[714, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 1012, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 3325, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 3664, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 714, 10938, 714, 714, 3938, 3615, 3499, 839, 839, 839, 714, 714, 714, 714, 714, 714, 714, 714, 714, 714, 839, 839, 839, 839, 839, 3534, 3405, 3370, 4013, 3454, 3888, 3570, 714])),
    (0x56dcd4, 92, '.rodata', 'exchange', 'jump_table', '0x1b1c130',
     'LLVM 23-entry relative switch jump table for 0x1b1c130 (0x56dcd4)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22), block_offsets=[777, 2258, 1951, 2107, 1412, 2509, 2880, 2175, 3118, 1729, 3030, 1324, 1500, 2782, 1236, 2019, 1121, 2326, 2948, 3257, 2414, 2594, 3213])),
    (0x5c9035, 2, '.rodata', 'exchange', 'rodata_lit', '0x1b1c130',
     "string literal 'dp' (0x5c9035)",
     dict(needle=b'dp')),
    (0x5c9037, 2, '.rodata', 'exchange', 'rodata_lit', '0x1b1c130',
     "string literal 'du' (0x5c9037)",
     dict(needle=b'du')),
    (0x5c9039, 2, '.rodata', 'exchange', 'rodata_lit', '0x1b1c130',
     "string literal 'os' (0x5c9039)",
     dict(needle=b'os')),
    (0x5c903b, 3, '.rodata', 'exchange', 'rodata_lit', '0x1b1c130',
     "string literal 'pmv' (0x5c903b)",
     dict(needle=b'pmv')),
    (0x5c903e, 3, '.rodata', 'exchange', 'rodata_lit', '0x1b1c130',
     "string literal 'pma' (0x5c903e)",
     dict(needle=b'pma')),
    (0x5c9042, 3, '.rodata', 'exchange', 'rodata_lit', '0x1b1c130',
     "string literal 'bog' (0x5c9042)",
     dict(needle=b'bog')),
    (0x5c9045, 3, '.rodata', 'exchange', 'rodata_lit', '0x1b1c130',
     "string literal 'pml' (0x5c9045)",
     dict(needle=b'pml')),
    (0x5c9048, 3, '.rodata', 'exchange', 'rodata_lit', '0x1b1c130',
     "string literal 'bwo' (0x5c9048)",
     dict(needle=b'bwo')),
    (0x5c904b, 3, '.rodata', 'exchange', 'rodata_lit', '0x1b1c130',
     "string literal 'mbs' (0x5c904b)",
     dict(needle=b'mbs')),
    (0x5d19a8, 92, '.rodata', 'exchange', 'jump_table', '0x1f4fd20',
     'LLVM 23-entry relative switch jump table for 0x1f4fd20 (0x5d19a8)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22), block_offsets=[647, 1721, 1329, 1509, 1013, 2022, 2336, 1600, 2608, 1228, 2516, 921, 1137, 2244, 829, 1420, 738, 1809, 2424, 2802, 1901, 2146, 2729])),
    (0x5d269f, 2, '.rodata', 'exchange', 'rodata_lit', '0x1f4fd20',
     "string literal 'dp' (0x5d269f)",
     dict(needle=b'dp')),
    (0x5d26a1, 2, '.rodata', 'exchange', 'rodata_lit', '0x1f4fd20',
     "string literal 'du' (0x5d26a1)",
     dict(needle=b'du')),
    (0x5d26a3, 2, '.rodata', 'exchange', 'rodata_lit', '0x1f4fd20',
     "string literal 'os' (0x5d26a3)",
     dict(needle=b'os')),
    (0x5d26a5, 3, '.rodata', 'exchange', 'rodata_lit', '0x1f4fd20',
     "string literal 'pmv' (0x5d26a5)",
     dict(needle=b'pmv')),
    (0x5d26a8, 3, '.rodata', 'exchange', 'rodata_lit', '0x1f4fd20',
     "string literal 'pma' (0x5d26a8)",
     dict(needle=b'pma')),
    (0x5d26ac, 3, '.rodata', 'exchange', 'rodata_lit', '0x1f4fd20',
     "string literal 'bog' (0x5d26ac)",
     dict(needle=b'bog')),
    (0x5d26af, 3, '.rodata', 'exchange', 'rodata_lit', '0x1f4fd20',
     "string literal 'pml' (0x5d26af)",
     dict(needle=b'pml')),
    (0x5d26b2, 3, '.rodata', 'exchange', 'rodata_lit', '0x1f4fd20',
     "string literal 'bwo' (0x5d26b2)",
     dict(needle=b'bwo')),
    (0x5d26b5, 3, '.rodata', 'exchange', 'rodata_lit', '0x1f4fd20',
     "string literal 'mbs' (0x5d26b5)",
     dict(needle=b'mbs')),
    (0x5d3601, 2, '.rodata', 'exchange', 'rodata_lit', '0x1e7f640',
     "string literal 'ln' (0x5d3601)",
     dict(needle=b'ln')),
    (0x5d3603, 2, '.rodata', 'exchange', 'rodata_lit', '0x1e7f640',
     "string literal 'no' (0x5d3603)",
     dict(needle=b'no')),
    (0x5ec930, 28, '.rodata', 'exchange', 'jump_table', '0x2416ea0',
     'LLVM 7-entry relative switch jump table for 0x2416ea0 (0x5ec930)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6), block_offsets=[33, 415, 195, 305, 147, 525, 570])),
    (0x5ec94c, 32, '.rodata', 'exchange', 'jump_table', '0x2417d70',
     'LLVM 8-entry relative switch jump table for 0x2417d70 (0x5ec94c)',
     dict(classes=(0, 0, 0, 0, 1, 2, 3, 4), block_offsets=[769, 769, 769, 769, 328, 164, 307, 314])),
    (0x5ec96c, 32, '.rodata', 'exchange', 'jump_table', '0x2417d70',
     'LLVM 8-entry relative switch jump table for 0x2417d70 (0x5ec96c)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7), block_offsets=[264, 475, 377, 417, 336, 518, 696, 454])),
    (0x5ef5a8, 28, '.rodata', 'exchange', 'jump_table', '0x2588530',
     'LLVM 7-entry relative switch jump table for 0x2588530 (0x5ef5a8)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6), block_offsets=[537, 687, 659, 673, 645, 701, 715])),
    (0x5ef5c4, 28, '.rodata', 'exchange', 'jump_table', '0x2588530',
     'LLVM 7-entry relative switch jump table for 0x2588530 (0x5ef5c4)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6), block_offsets=[1119, 1194, 1144, 1169, 747, 1219, 1244])),
    (0x5f6f5b, 2, '.rodata', 'exchange', 'rodata_lit', '0x275af60',
     "string literal 'at' (0x5f6f5b)",
     dict(needle=b'at')),
    (0x5f6f5d, 3, '.rodata', 'exchange', 'rodata_lit', '0x275af60',
     "string literal 'vnm' (0x5f6f5d)",
     dict(needle=b'vnm')),
    (0x601fd0, 24, '.rodata', 'exchange', 'rodata_lit', '0x2c71eb0',
     "string literal 'HyperEvm not initialized' (0x601fd0)",
     dict(needle=b'HyperEvm not initialized')),
    (0x602d1c, 16, '.rodata', 'exchange', 'rel_lut', '0x294ceb0',
     'LLVM 4-entry relative lookup table to tier tables [0x457d00, 0x457b00, 0x457f00, 0x457d00] (0x602d1c)',
     dict(classes=(0, 1, 2, 0), target_addrs=[4553984, 4553472, 4554496, 4553984])),
    (0x60a4d0, 16, '.rodata', 'exchange', 'jump_table', '0x2bdf8f0',
     'LLVM 4-entry relative switch jump table for 0x2bdf8f0 (0x60a4d0)',
     dict(classes=(0, 1, 2, 3), block_offsets=[9808, 9758, 9776, 9997])),
    (0x60a558, 456, '.rodata', 'exchange', 'jump_table', '0x2bf00f0',
     'LLVM 114-entry relative switch jump table for 0x2bf00f0 (0x60a558)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 9, 23, 24, 25, 26, 27, 9, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 9, 45, 9, 46, 47, 48, 9, 49, 50, 9, 9, 51, 52, 53, 54, 9, 9, 55, 56, 57, 58, 59, 9, 60, 61, 62, 9, 9, 63, 9, 64, 9, 65, 66, 67, 68, 9, 69, 70, 71, 72, 73, 74, 75, 9, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 9, 87, 88, 89, 90, 91, 92, 93, 9, 9, 94), block_offsets=[4261, 4322, 3574, 4031, 3496, 4400, 4461, 4201, 4534, 1039, 5046, 4348, 3695, 4374, 3001, 2829, 2671, 2731, 2253, 5106, 4790, 3350, 3971, 1039, 4863, 2014, 2942, 4594, 5438, 1039, 2424, 3061, 3225, 1920, 5612, 5327, 2266, 5166, 5301, 2488, 4850, 3087, 4924, 3410, 4123, 4175, 3522, 1039, 3447, 1039, 4149, 2141, 2855, 1039, 5850, 2791, 1039, 1039, 1697, 2227, 5275, 5487, 1039, 1039, 5550, 2640, 4092, 1722, 5758, 1039, 1456, 2167, 3186, 1039, 1039, 3126, 1039, 1335, 1039, 1283, 4643, 4690, 5525, 1039, 1956, 6054, 6002, 1372, 3548, 1753, 3755, 1039, 5881, 1516, 6115, 3634, 6237, 5941, 5789, 2063, 5698, 5581, 1637, 1039, 1430, 2386, 2102, 1296, 1257, 5215, 4751, 1039, 1039, 2128])),
    (0x60a778, 20, '.rodata', 'exchange', 'jump_table', '0x2c32960',
     'LLVM 5-entry relative switch jump table for 0x2c32960 (0x60a778)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[43, 1127, 852, 1051, 640])),
    (0x60a78c, 28, '.rodata', 'exchange', 'jump_table', '0x2c37ee0',
     'LLVM 7-entry relative switch jump table for 0x2c37ee0 (0x60a78c)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6), block_offsets=[60, 360, 213, 282, 148, 477, 581])),
    (0x60a7a8, 72, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 18-entry relative switch jump table for 0x2c47660 (0x60a7a8)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 7, 7, 3, 8, 9, 3, 10, 11, 12), block_offsets=[253, 253, 795, 611, 820, 815, 1394, 454, 78, 78, 78, 820, 1242, 302, 820, 606, 279, 845])),
    (0x60a7f0, 16, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 4-entry relative switch jump table for 0x2c47660 (0x60a7f0)',
     dict(classes=(0, 1, 2, 3), block_offsets=[2729, 2890, 2806, 2816])),
    (0x60a800, 72, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 18-entry relative switch jump table for 0x2c47660 (0x60a800)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16), block_offsets=[1031, 1031, 1235, 3237, 3293, 3301, 3265, 3309, 3257, 3305, 3249, 3311, 3253, 3297, 3245, 3261, 3241, 3269])),
    (0x60a848, 72, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 18-entry relative switch jump table for 0x2c47660 (0x60a848)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17), block_offsets=[4426, 6869, 5959, 6364, 5090, 7501, 8206, 6483, 8967, 5576, 8584, 4967, 5196, 7832, 4936, 6072, 4813, 7281])),
    (0x60a890, 72, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 18-entry relative switch jump table for 0x2c47660 (0x60a890)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15870, 18346, 19138, 19206, 18653, 18910, 18616, 18873, 18579, 19084, 18763, 18542, 18346, 18368, 19020, 19870])),
    (0x60a8d8, 72, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 18-entry relative switch jump table for 0x2c47660 (0x60a8d8)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15870, 18346, 19138, 19206, 18653, 18910, 18616, 18873, 18579, 19084, 18763, 18542, 18346, 18368, 19870, 19228])),
    (0x60a920, 72, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 18-entry relative switch jump table for 0x2c47660 (0x60a920)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15870, 18346, 19138, 19206, 18653, 18910, 18616, 18873, 18579, 19084, 18763, 18542, 18346, 19870, 19020, 19228])),
    (0x60a968, 16, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 4-entry relative switch jump table for 0x2c47660 (0x60a968)',
     dict(classes=(0, 1, 2, 3), block_offsets=[14880, 14887, 16848, 16919])),
    (0x60a978, 72, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 18-entry relative switch jump table for 0x2c47660 (0x60a978)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16), block_offsets=[3774, 3774, 15870, 18346, 19138, 19206, 18653, 18910, 18616, 18873, 18579, 19084, 18763, 18542, 19870, 18368, 19020, 19228])),
    (0x60a9c0, 72, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 18-entry relative switch jump table for 0x2c47660 (0x60a9c0)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15870, 18346, 19138, 19206, 18653, 18910, 18616, 18873, 18579, 19084, 18763, 19870, 18346, 18368, 19020, 19228])),
    (0x60aa08, 72, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 18-entry relative switch jump table for 0x2c47660 (0x60aa08)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15870, 18346, 19138, 19206, 18653, 18910, 18616, 18873, 18579, 19084, 19870, 18542, 18346, 18368, 19020, 19228])),
    (0x60aa50, 72, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 18-entry relative switch jump table for 0x2c47660 (0x60aa50)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15870, 18346, 19138, 19206, 18653, 18910, 18616, 18873, 18579, 19870, 18763, 18542, 18346, 18368, 19020, 19228])),
    (0x60aa98, 72, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 18-entry relative switch jump table for 0x2c47660 (0x60aa98)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15870, 18346, 19138, 19206, 18653, 18910, 18616, 18873, 19870, 19084, 18763, 18542, 18346, 18368, 19020, 19228])),
    (0x60aae0, 72, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 18-entry relative switch jump table for 0x2c47660 (0x60aae0)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15870, 18346, 19138, 19206, 18653, 18910, 18616, 19870, 18579, 19084, 18763, 18542, 18346, 18368, 19020, 19228])),
    (0x60ab28, 72, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 18-entry relative switch jump table for 0x2c47660 (0x60ab28)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15870, 18346, 19138, 19206, 18653, 18910, 19870, 18873, 18579, 19084, 18763, 18542, 18346, 18368, 19020, 19228])),
    (0x60ab70, 72, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 18-entry relative switch jump table for 0x2c47660 (0x60ab70)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15870, 18346, 19138, 19206, 18653, 19870, 18616, 18873, 18579, 19084, 18763, 18542, 18346, 18368, 19020, 19228])),
    (0x60abb8, 72, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 18-entry relative switch jump table for 0x2c47660 (0x60abb8)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15870, 18346, 19138, 19206, 19870, 18910, 18616, 18873, 18579, 19084, 18763, 18542, 18346, 18368, 19020, 19228])),
    (0x60ac00, 72, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 18-entry relative switch jump table for 0x2c47660 (0x60ac00)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15870, 18346, 19138, 19870, 18653, 18910, 18616, 18873, 18579, 19084, 18763, 18542, 18346, 18368, 19020, 19228])),
    (0x60ac48, 72, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 18-entry relative switch jump table for 0x2c47660 (0x60ac48)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15870, 18346, 19870, 19206, 18653, 18910, 18616, 18873, 18579, 19084, 18763, 18542, 18346, 18368, 19020, 19228])),
    (0x60ac90, 72, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 18-entry relative switch jump table for 0x2c47660 (0x60ac90)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16), block_offsets=[3774, 3774, 15870, 19870, 19138, 19206, 18653, 18910, 18616, 18873, 18579, 19084, 18763, 18542, 18346, 18368, 19020, 19228])),
    (0x60acd8, 72, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 18-entry relative switch jump table for 0x2c47660 (0x60acd8)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 19870, 18346, 19138, 19206, 18653, 18910, 18616, 18873, 18579, 19084, 18763, 18542, 18346, 18368, 19020, 19228])),
    (0x60ad20, 72, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 18-entry relative switch jump table for 0x2c47660 (0x60ad20)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 3, 14, 15, 16), block_offsets=[3774, 19870, 15870, 18346, 19138, 19206, 18653, 18910, 18616, 18873, 18579, 19084, 18763, 18542, 18346, 18368, 19020, 19228])),
    (0x60ad68, 68, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 17-entry relative switch jump table for 0x2c47660 (0x60ad68)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16), block_offsets=[22586, 22780, 23212, 23066, 22717, 23463, 23365, 23337, 23305, 23289, 23196, 23100, 23039, 23011, 22992, 22599, 23395])),
    (0x60adac, 72, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 18-entry relative switch jump table for 0x2c47660 (0x60adac)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 3, 14, 15, 16), block_offsets=[19870, 3774, 15870, 18346, 19138, 19206, 18653, 18910, 18616, 18873, 18579, 19084, 18763, 18542, 18346, 18368, 19020, 19228])),
    (0x60adf4, 72, '.rodata', 'exchange', 'jump_table', '0x2c47660',
     'LLVM 18-entry relative switch jump table for 0x2c47660 (0x60adf4)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15870, 18346, 19138, 19206, 18653, 18910, 18616, 18873, 18579, 19084, 18763, 18542, 18346, 18368, 19020, 19228])),
    (0x60aeec, 16, '.rodata', 'exchange', 'jump_table', '0x2c58c70',
     'LLVM 4-entry relative switch jump table for 0x2c58c70 (0x60aeec)',
     dict(classes=(0, 1, 2, 3), block_offsets=[47, 415, 126, 349])),
    (0x60aefc, 52, '.rodata', 'exchange', 'jump_table', '0x2c59960',
     'LLVM 13-entry relative switch jump table for 0x2c59960 (0x60aefc)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12), block_offsets=[103, 1312, 926, 1047, 308, 1354, 1396, 1165, 1687, 454, 1510, 145, 425])),
    (0x60af30, 16, '.rodata', 'exchange', 'jump_table', '0x2c74e40',
     'LLVM 4-entry relative switch jump table for 0x2c74e40 (0x60af30)',
     dict(classes=(0, 1, 0, 1), block_offsets=[1182, 773, 1182, 773])),
    (0x60c482, 2, '.rodata', 'exchange', 'rodata_lit', '0x2bbdba0',
     "string literal 'pc' (0x60c482)",
     dict(needle=b'pc')),
    (0x60c484, 1, '.rodata', 'exchange', 'rodata_lit', '0x2bbdba0',
     "string literal 'M' (0x60c484)",
     dict(needle=b'M')),
    (0x60c486, 1, '.rodata', 'exchange', 'rodata_lit', '0x2bbdba0',
     "string literal 'y' (0x60c486)",
     dict(needle=b'y')),
    (0x60caea, 3, '.rodata', 'exchange', 'rodata_lit', '0x2c680a0',
     "string literal 'apw' (0x60caea)",
     dict(needle=b'apw')),
    (0x60caed, 3, '.rodata', 'exchange', 'rodata_lit', '0x2c680a0',
     "string literal 'ape' (0x60caed)",
     dict(needle=b'ape')),
    (0x60caf0, 3, '.rodata', 'exchange', 'rodata_lit', '0x2c680a0',
     "string literal 'tse' (0x60caf0)",
     dict(needle=b'tse')),
    (0x60caf3, 3, '.rodata', 'exchange', 'rodata_lit', '0x2c680a0',
     "string literal 'mts' (0x60caf3)",
     dict(needle=b'mts')),
    (0x60caf6, 3, '.rodata', 'exchange', 'rodata_lit', '0x2c680a0',
     "string literal 'nts' (0x60caf6)",
     dict(needle=b'nts')),
    (0x60ce30, 22, '.rodata', 'exchange', 'rodata_lit', '0x2c6c800',
     "string literal 'post_only_until_height' (0x60ce30)",
     dict(needle=b'post_only_until_height')),
    (0x60dc48, 20, '.rodata', 'exchange', 'rodata_lit', '0x2bdf8f0',
     '20-byte H160 address constant 0xa150...b0a0 (0x60dc48)',
     dict(needle=b'\xa1P\x99\xa3\x0b\xbf.h\x94-oLC\xd7\r\x04\xfa\xea\xb0\xa0')),
    (0x60dc5c, 20, '.rodata', 'exchange', 'rodata_lit', '0x2bdf8f0',
     '20-byte H160 address constant 0xdfc2...f303 (0x60dc5c)',
     dict(needle=b'\xdf\xc2K\x07{\xc1BZ\xd1\xde\xa7[\xcbo\x81X\xe1\r\xf3\x03')),
    (0x60e19e, 18, '.rodata', 'exchange', 'rodata_lit', '0x2bdf8f0',
     "string literal 'distribute_funding' (0x60e19e)",
     dict(needle=b'distribute_funding')),
    (0x60e1b0, 23, '.rodata', 'exchange', 'rodata_lit', '0x2bdf8f0',
     "string literal 'apply_bole_liquidations' (0x60e1b0)",
     dict(needle=b'apply_bole_liquidations')),
    (0x60e1c7, 20, '.rodata', 'exchange', 'rodata_lit', '0x2bdf8f0',
     '20-byte [0xbb; 20] H160 address constant (0x60e1c7)',
     dict(needle=b'\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb')),
    (0x60e1db, 20, '.rodata', 'exchange', 'rodata_lit', '0x2bdf8f0',
     "string literal 'update_funding_rates' (0x60e1db)",
     dict(needle=b'update_funding_rates')),
    (0x60e1ef, 20, '.rodata', 'exchange', 'rodata_lit', '0x2bdf8f0',
     '20-byte H160 system address 7 constant (0x60e1ef)',
     dict(needle=b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x07')),
    (0x60e203, 27, '.rodata', 'exchange', 'rodata_lit', '0x2bdf8f0',
     "string literal 'refresh_hip3_stale_mark_pxs' (0x60e203)",
     dict(needle=b'refresh_hip3_stale_mark_pxs')),
    (0x60e21e, 28, '.rodata', 'exchange', 'rodata_lit', '0x2bdf8f0',
     "string literal 'prune_book_empty_user_states' (0x60e21e)",
     dict(needle=b'prune_book_empty_user_states')),
    (0x60e23a, 34, '.rodata', 'exchange', 'rodata_lit', '0x2bdf8f0',
     "string literal 'cancel_aggressive_orders_at_oi_cap' (0x60e23a)",
     dict(needle=b'cancel_aggressive_orders_at_oi_cap')),
    (0x60e25c, 34, '.rodata', 'exchange', 'rodata_lit', '0x2bdf8f0',
     "string literal 'refresh_main_perp_dex_stale_oracle' (0x60e25c)",
     dict(needle=b'refresh_main_perp_dex_stale_oracle')),
    (0x60e27e, 34, '.rodata', 'exchange', 'rodata_lit', '0x2bfc4e0',
     "string literal 'quote token (e.g., 1 USDC or USDT)' (0x60e27e)",
     dict(needle=b'quote token (e.g., 1 USDC or USDT)')),
    (0x60e2a0, 20, '.rodata', 'exchange', 'rodata_lit', '0x2c01920',
     '20-byte H160 burn address 0x0000...dead constant (0x60e2a0)',
     dict(needle=b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xde\xad')),
    (0x60e2d0, 46, '.rodata', 'exchange', 'rodata_lit', '0x2c47660',
     "string literal 'all assets must be halted before disablin...' covering 3 refs (0x60e2d0)",
     dict(needle=b'all assets must be halted before disabling dex', covered_addresses=['0x60e2d0', '0x60e2e0', '0x60e2ee'])),
    (0x60e2fe, 30, '.rodata', 'exchange', 'rodata_lit', '0x2c47660',
     "string literal 'already disabled by validators' covering 2 refs (0x60e2fe)",
     dict(needle=b'already disabled by validators', covered_addresses=['0x60e2fe', '0x60e30c'])),
    (0x60e31c, 41, '.rodata', 'exchange', 'rodata_lit', '0x2c47660',
     "string literal 'already disabled by quote token migration' covering 3 refs (0x60e31c)",
     dict(needle=b'already disabled by quote token migration', covered_addresses=['0x60e31c', '0x60e32c', '0x60e335'])),
    (0x60e345, 26, '.rodata', 'exchange', 'rodata_lit', '0x2c4e550',
     "string literal 'cross margin not supported' covering 2 refs (0x60e345)",
     dict(needle=b'cross margin not supported', covered_addresses=['0x60e345', '0x60e34f'])),
    (0x60e35f, 75, '.rodata', 'exchange', 'rodata_lit', '0x2c4e550',
     "string literal 'Cannot change normal margin mode to stric...' covering 5 refs (0x60e35f)",
     dict(needle=b'Cannot change normal margin mode to strict isolated or no cross margin mode', covered_addresses=['0x60e35f', '0x60e36f', '0x60e37f', '0x60e38f', '0x60e39a'])),
    (0x60e3aa, 44, '.rodata', 'exchange', 'rodata_lit', '0x2c47660',
     "string literal 'can only change perp annotation once per day' covering 3 refs (0x60e3aa)",
     dict(needle=b'can only change perp annotation once per day', covered_addresses=['0x60e3aa', '0x60e3ba', '0x60e3c6'])),
    (0x60e44e, 28, '.rodata', 'exchange', 'rodata_lit', '0x2c509b0',
     "string literal 'externalPerpPxs missing perp' covering 2 refs (0x60e44e)",
     dict(needle=b'externalPerpPxs missing perp', covered_addresses=['0x60e44e', '0x60e45a'])),
    (0x60e46a, 31, '.rodata', 'exchange', 'rodata_lit', '0x2c52d30',
     "string literal 'quote token has empty book side' (0x60e46a)",
     dict(needle=b'quote token has empty book side')),
    (0x60e489, 34, '.rodata', 'exchange', 'rodata_lit', '0x2c52d30',
     "string literal 'can deploy at most one quote token' (0x60e489)",
     dict(needle=b'can deploy at most one quote token')),
    (0x60e4ab, 31, '.rodata', 'exchange', 'rodata_lit', '0x2c52d30',
     "string literal 'quote token must have USDC pair' (0x60e4ab)",
     dict(needle=b'quote token must have USDC pair')),
    (0x60e4ca, 156, '.rodata', 'exchange', 'rodata_lit', '0x2c544f0',
     "string literal 'Finalization must be sent by the deployer...' (0x60e4ca)",
     dict(needle=b'Finalization must be sent by the deployer of the HyperEVM contract, and `nonce` field must be the nonce used by the HyperEVM contract deployment transaction')),
    (0x60e566, 56, '.rodata', 'exchange', 'rodata_lit', '0x2c544f0',
     "string literal 'First storage slot of EVM contract does n...' (0x60e566)",
     dict(needle=b'First storage slot of EVM contract does not match sender')),
    (0x60e59e, 18, '.rodata', 'exchange', 'rodata_lit', '0x2c544f0',
     "string literal 'HyperCore deployer' (0x60e59e)",
     dict(needle=b'HyperCore deployer')),
    (0x60e5b0, 57, '.rodata', 'exchange', 'rodata_lit', '0x2c544f0',
     "string literal 'Custom storage slot of EVM contract does ...' (0x60e5b0)",
     dict(needle=b'Custom storage slot of EVM contract does not match sender')),
    (0x60e5e9, 28, '.rodata', 'exchange', 'rodata_lit', '0x2c544f0',
     "string literal 'Pending EVM contract missing' (0x60e5e9)",
     dict(needle=b'Pending EVM contract missing')),
    (0x60e605, 33, '.rodata', 'exchange', 'rodata_lit', '0x2c552f0',
     "string literal 'unable to unset usdc evm contract' (0x60e605)",
     dict(needle=b'unable to unset usdc evm contract')),
    (0x60e626, 34, '.rodata', 'exchange', 'rodata_lit', '0x2c552f0',
     "string literal 'must unset usdc evm contract first' (0x60e626)",
     dict(needle=b'must unset usdc evm contract first')),
    (0x60e648, 27, '.rodata', 'exchange', 'rodata_lit', '0x2c51f20',
     "string literal 'Native token already exists' (0x60e648)",
     dict(needle=b'Native token already exists')),
    (0x60e6b2, 35, '.rodata', 'exchange', 'rodata_lit', '0x2c57090',
     "string literal 'could not convert perp usdc to spot' (0x60e6b2)",
     dict(needle=b'could not convert perp usdc to spot')),
    (0x60e6fa, 59, '.rodata', 'exchange', 'rodata_lit', '0x2c55a20',
     "string literal 'at most 10000 genesis users and 2 anchor ...' (0x60e6fa)",
     dict(needle=b'at most 10000 genesis users and 2 anchor tokens are allowed')),
    (0x60e735, 49, '.rodata', 'exchange', 'rodata_lit', '0x2c55a20',
     "string literal 'vaults and subaccounts are not allowed in...' (0x60e735)",
     dict(needle=b'vaults and subaccounts are not allowed in genesis')),
    (0x60e766, 24, '.rodata', 'exchange', 'rodata_lit', '0x2c55a20',
     "string literal 'missing token max_supply' (0x60e766)",
     dict(needle=b'missing token max_supply')),
    (0x60e7a4, 24, '.rodata', 'exchange', 'rodata_lit', '0x2c5bac0',
     "string literal 'invalid settlement price' (0x60e7a4)",
     dict(needle=b'invalid settlement price')),
    (0x60e7e3, 19, '.rodata', 'exchange', 'rodata_lit', '0x2c59960',
     "string literal 'invalid description' (0x60e7e3)",
     dict(needle=b'invalid description')),
    (0x60e7f6, 12, '.rodata', 'exchange', 'rodata_lit', '0x2c59960',
     "string literal 'invalid name' (0x60e7f6)",
     dict(needle=b'invalid name')),
    (0x60e802, 23, '.rodata', 'exchange', 'rodata_lit', '0x2c59960',
     "string literal 'invalid settle outcomes' (0x60e802)",
     dict(needle=b'invalid settle outcomes')),
    (0x60e819, 55, '.rodata', 'exchange', 'rodata_lit', '0x2c5be90',
     "string literal 'question settlement must include all rema...' (0x60e819)",
     dict(needle=b'question settlement must include all remaining outcomes')),
    (0x60e850, 38, '.rodata', 'exchange', 'rodata_lit', '0x2c5be90',
     "string literal 'question settlement must have a winner' (0x60e850)",
     dict(needle=b'question settlement must have a winner')),
    (0x60e876, 51, '.rodata', 'exchange', 'rodata_lit', '0x2c5be90',
     "string literal 'question outcomes must be settled to exac...' (0x60e876)",
     dict(needle=b'question outcomes must be settled to exactly 0 or 1')),
    (0x60e8a9, 36, '.rodata', 'exchange', 'rodata_lit', '0x2c5be90',
     "string literal 'invalid question settlement fraction' (0x60e8a9)",
     dict(needle=b'invalid question settlement fraction')),
    (0x60e8cd, 35, '.rodata', 'exchange', 'rodata_lit', '0x2c5be90',
     "string literal 'invalid question settlement outcome' (0x60e8cd)",
     dict(needle=b'invalid question settlement outcome')),
    (0x60e94f, 38, '.rodata', 'exchange', 'rodata_lit', '0x2c5fa80',
     "string literal 'duplicate outcome name and description' (0x60e94f)",
     dict(needle=b'duplicate outcome name and description')),
    (0x60e975, 27, '.rodata', 'exchange', 'rodata_lit', '0x2c607e0',
     "string literal 'incorrect question deployer' (0x60e975)",
     dict(needle=b'incorrect question deployer')),
    (0x60e990, 21, '.rodata', 'exchange', 'rodata_lit', '0x2c47660',
     "string literal 'perp DEX not disabled' (0x60e990)",
     dict(needle=b'perp DEX not disabled')),
    (0x60e9a5, 25, '.rodata', 'exchange', 'rodata_lit', '0x2c47660',
     "string literal 'perp DEX already migrated' covering 2 refs (0x60e9a5)",
     dict(needle=b'perp DEX already migrated', covered_addresses=['0x60e9a5', '0x60e9ae'])),
    (0x60e9c5, 62, '.rodata', 'exchange', 'rodata_lit', '0x2c71eb0',
     "string literal 'assertion failed: freeze_height >= self.l...' (0x60e9c5)",
     dict(needle=b'assertion failed: freeze_height >= self.locus.context.height()')),
    (0x60ea04, 42, '.rodata', 'exchange', 'rodata_lit', '0x2c71eb0',
     "string literal 'build_small_evm_block_and_apply_l1_effects' (0x60ea04)",
     dict(needle=b'build_small_evm_block_and_apply_l1_effects')),
    (0x60ea2e, 40, '.rodata', 'exchange', 'rodata_lit', '0x2c71eb0',
     "string literal 'build_big_evm_block_and_apply_l1_effects' (0x60ea2e)",
     dict(needle=b'build_big_evm_block_and_apply_l1_effects')),
    (0x6815c4, 900, '.rodata', 'exchange', 'jump_table', '0x30b07c0',
     'LLVM 225-entry relative switch jump table for 0x30b07c0 (0x6815c4)',
     dict(classes=(0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 5, 0, 0, 6, 7, 8, 9, 9, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 9, 9, 9, 9, 10, 11, 12, 13, 14, 15, 16, 0), block_offsets=[174, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 290, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 416, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 3402, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 174, 3391, 174, 174, 3460, 3254, 3223, 218, 218, 218, 174, 174, 174, 174, 174, 174, 174, 174, 174, 174, 218, 218, 218, 218, 218, 3587, 3545, 3618, 3499, 3415, 3296, 3346, 174])),
    (0x681948, 72, '.rodata', 'exchange', 'jump_table', '0x30b07c0',
     'LLVM 18-entry relative switch jump table for 0x30b07c0 (0x681948)',
     dict(classes=(0, 1, 2, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 4, 5, 6, 7, 8), block_offsets=[251, 3912, 3977, 4012, 4012, 4012, 4012, 4012, 4012, 4012, 4012, 4012, 4012, 4038, 4048, 3902, 3957, 3967])),
    (0x681990, 900, '.rodata', 'exchange', 'jump_table', '0x30b07c0',
     'LLVM 225-entry relative switch jump table for 0x30b07c0 (0x681990)',
     dict(classes=(0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 5, 0, 0, 6, 7, 8, 9, 9, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 9, 9, 9, 9, 10, 11, 12, 13, 14, 15, 16, 0), block_offsets=[775, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 1025, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 1139, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 1477, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 9685, 775, 8159, 775, 775, 1717, 1428, 1312, 952, 952, 952, 775, 775, 775, 775, 775, 775, 775, 775, 775, 775, 952, 952, 952, 952, 952, 1347, 1218, 1183, 1828, 1267, 1667, 1383, 775])),
    (0x681d14, 72, '.rodata', 'exchange', 'jump_table', '0x30b07c0',
     'LLVM 18-entry relative switch jump table for 0x30b07c0 (0x681d14)',
     dict(classes=(0, 1, 2, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 4, 5, 6, 7, 8), block_offsets=[986, 2148, 2106, 8204, 8204, 8204, 8204, 8204, 8204, 8204, 8204, 8204, 8204, 2194, 2208, 2099, 2201, 2215])),
    (0x681d5c, 24, '.rodata', 'exchange', 'jump_table', '0x30b07c0',
     'LLVM 6-entry relative switch jump table for 0x30b07c0 (0x681d5c)',
     dict(classes=(0, 1, 2, 3, 4, 5), block_offsets=[837, 2500, 2735, 2971, 2862, 2817])),
    (0x731fa4, 900, '.rodata', 'exchange', 'jump_table', '0x3309630',
     'LLVM 225-entry relative switch jump table for 0x3309630 (0x731fa4)',
     dict(classes=(0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 5, 0, 0, 6, 7, 8, 9, 9, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 9, 9, 9, 9, 10, 11, 12, 13, 14, 15, 16, 0), block_offsets=[165, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 265, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 5015, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 5607, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 165, 5596, 165, 165, 5665, 5459, 5428, 193, 193, 193, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 193, 193, 193, 193, 193, 5792, 5750, 5823, 5704, 5620, 5501, 5551, 165])),
    (0x732328, 72, '.rodata', 'exchange', 'jump_table', '0x3309630',
     'LLVM 18-entry relative switch jump table for 0x3309630 (0x732328)',
     dict(classes=(0, 1, 2, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 4, 5, 6, 7, 8), block_offsets=[226, 6036, 6101, 6136, 6136, 6136, 6136, 6136, 6136, 6136, 6136, 6136, 6136, 6162, 6172, 6026, 6081, 6091])),
    (0x732370, 900, '.rodata', 'exchange', 'jump_table', '0x3309630',
     'LLVM 225-entry relative switch jump table for 0x3309630 (0x732370)',
     dict(classes=(0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 5, 0, 0, 6, 7, 8, 9, 9, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 9, 9, 9, 9, 10, 11, 12, 13, 14, 15, 16, 0), block_offsets=[714, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 1012, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 3325, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 3664, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 714, 10938, 714, 714, 3938, 3615, 3499, 839, 839, 839, 714, 714, 714, 714, 714, 714, 714, 714, 714, 714, 839, 839, 839, 839, 839, 3534, 3405, 3370, 4013, 3454, 3888, 3570, 714])),
    (0x7326f4, 92, '.rodata', 'exchange', 'jump_table', '0x3309630',
     'LLVM 23-entry relative switch jump table for 0x3309630 (0x7326f4)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22), block_offsets=[777, 2258, 1951, 2107, 1412, 2509, 2880, 2175, 3118, 1729, 3030, 1324, 1500, 2782, 1236, 2019, 1121, 2326, 2948, 3257, 2414, 2594, 3213])),
    (0x7939d0, 2, '.rodata', 'exchange', 'rodata_lit', '0x3309630',
     "string literal 'dp' (0x7939d0)",
     dict(needle=b'dp')),
    (0x7939d2, 2, '.rodata', 'exchange', 'rodata_lit', '0x3309630',
     "string literal 'du' (0x7939d2)",
     dict(needle=b'du')),
    (0x7939d4, 2, '.rodata', 'exchange', 'rodata_lit', '0x3309630',
     "string literal 'os' (0x7939d4)",
     dict(needle=b'os')),
    (0x7939d6, 3, '.rodata', 'exchange', 'rodata_lit', '0x3309630',
     "string literal 'pmv' (0x7939d6)",
     dict(needle=b'pmv')),
    (0x7939d9, 3, '.rodata', 'exchange', 'rodata_lit', '0x3309630',
     "string literal 'pma' (0x7939d9)",
     dict(needle=b'pma')),
    (0x7939dd, 3, '.rodata', 'exchange', 'rodata_lit', '0x3309630',
     "string literal 'bog' (0x7939dd)",
     dict(needle=b'bog')),
    (0x7939e0, 3, '.rodata', 'exchange', 'rodata_lit', '0x3309630',
     "string literal 'pml' (0x7939e0)",
     dict(needle=b'pml')),
    (0x7939e3, 3, '.rodata', 'exchange', 'rodata_lit', '0x3309630',
     "string literal 'bwo' (0x7939e3)",
     dict(needle=b'bwo')),
    (0x7939e6, 3, '.rodata', 'exchange', 'rodata_lit', '0x3309630',
     "string literal 'mbs' (0x7939e6)",
     dict(needle=b'mbs')),
    (0x79c5c5, 2, '.rodata', 'exchange', 'rodata_lit', '0x3699620',
     "string literal 'dp' (0x79c5c5)",
     dict(needle=b'dp')),
    (0x79c5c7, 2, '.rodata', 'exchange', 'rodata_lit', '0x3699620',
     "string literal 'du' (0x79c5c7)",
     dict(needle=b'du')),
    (0x79c5ca, 2, '.rodata', 'exchange', 'rodata_lit', '0x3699620',
     "string literal 'os' (0x79c5ca)",
     dict(needle=b'os')),
    (0x79c5d7, 3, '.rodata', 'exchange', 'rodata_lit', '0x3699620',
     "string literal 'bog' (0x79c5d7)",
     dict(needle=b'bog')),
    (0x79c5da, 3, '.rodata', 'exchange', 'rodata_lit', '0x3699620',
     "string literal 'pml' (0x79c5da)",
     dict(needle=b'pml')),
    (0x79c5dd, 3, '.rodata', 'exchange', 'rodata_lit', '0x3699620',
     "string literal 'bwo' (0x79c5dd)",
     dict(needle=b'bwo')),
    (0x79c6db, 1, '.rodata', 'exchange', 'rodata_lit', '0x369dc80',
     "string literal 'T' (0x79c6db)",
     dict(needle=b'T')),
    (0x79c6de, 2, '.rodata', 'exchange', 'rodata_lit', '0x369dc80',
     "string literal 'pc' (0x79c6de)",
     dict(needle=b'pc')),
    (0x79c6e0, 1, '.rodata', 'exchange', 'rodata_lit', '0x369dc80',
     "string literal 'M' (0x79c6e0)",
     dict(needle=b'M')),
    (0x79c6e3, 1, '.rodata', 'exchange', 'rodata_lit', '0x369dc80',
     "string literal 'y' (0x79c6e3)",
     dict(needle=b'y')),
    (0x79d2d9, 8, '.rodata', 'exchange', 'rodata_lit', '0x2c59960',
     "string literal 'template' (0x79d2d9)",
     dict(needle=b'template')),
    (0x79d2e1, 1, '.rodata', 'exchange', 'rodata_lit', '0x2c59960',
     "string literal ':' (0x79d2e1)",
     dict(needle=b':')),
    (0x79d2e2, 42, '.rodata', 'exchange', 'rodata_lit', '0x2c59960',
     "string literal 'name cannot start with the template prefix' (0x79d2e2)",
     dict(needle=b'name cannot start with the template prefix')),
    (0x79d355, 39, '.rodata', 'exchange', 'rodata_lit', '0x2bdf8f0',
     "string literal 'validator_l1_vote_tracker_prune_expired' (0x79d355)",
     dict(needle=b'validator_l1_vote_tracker_prune_expired')),
    (0x7b3824, 28, '.rodata', 'exchange', 'jump_table', '0x3c2a670',
     'LLVM 7-entry relative switch jump table for 0x3c2a670 (0x7b3824)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6), block_offsets=[33, 411, 191, 301, 143, 521, 566])),
    (0x7b385c, 32, '.rodata', 'exchange', 'jump_table', '0x3c2ba70',
     'LLVM 8-entry relative switch jump table for 0x3c2ba70 (0x7b385c)',
     dict(classes=(0, 0, 0, 0, 1, 2, 3, 4), block_offsets=[769, 769, 769, 769, 328, 164, 307, 314])),
    (0x7b387c, 32, '.rodata', 'exchange', 'jump_table', '0x3c2ba70',
     'LLVM 8-entry relative switch jump table for 0x3c2ba70 (0x7b387c)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7), block_offsets=[264, 475, 377, 417, 336, 518, 696, 454])),
    (0x7ba6f8, 22, '.rodata', 'exchange', 'rodata_lit', '0x24209c0',
     "string literal 'enum AbstractionReturn' (0x7ba6f8)",
     dict(needle=b'enum AbstractionReturn')),
    (0x7bb1e5, 20, '.rodata', 'exchange', 'rodata_lit', '0x2c5fa80',
     '20-byte [0x00; 20] Address::ZERO covering 0x7bb1e5 & 0x7bb1f5 (0x7bb1e5)',
     dict(needle=b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', covered_addresses=['0x7bb1e5', '0x7bb1f5'])),
    (0x7bb22a, 29, '.rodata', 'exchange', 'rodata_lit', '0x2c5fa80',
     "string literal 'active outcome limit exceeded' (0x7bb22a)",
     dict(needle=b'active outcome limit exceeded')),
    (0x7bb247, 22, '.rodata', 'exchange', 'rodata_lit', '0x2c5fa80',
     "string literal 'outcome limit exceeded' (0x7bb247)",
     dict(needle=b'outcome limit exceeded')),
    (0x7bb25d, 24, '.rodata', 'exchange', 'rodata_lit', '0x3c08a60',
     "string literal 'invalid fallback outcome' (0x7bb25d)",
     dict(needle=b'invalid fallback outcome')),
    (0x7bb275, 30, '.rodata', 'exchange', 'rodata_lit', '0x2c5fa80',
     "string literal 'active question limit exceeded' (0x7bb275)",
     dict(needle=b'active question limit exceeded')),
    (0x7bb293, 23, '.rodata', 'exchange', 'rodata_lit', '0x2c5fa80',
     "string literal 'question limit exceeded' (0x7bb293)",
     dict(needle=b'question limit exceeded')),
    (0x7bb3dc, 45, '.rodata', 'exchange', 'rodata_lit', '0x3c0a180',
     "string literal 'too many outcomes deployed today for depl...' (0x7bb3dc)",
     dict(needle=b'too many outcomes deployed today for deployer')),
    (0x7bb409, 38, '.rodata', 'exchange', 'rodata_lit', '0x3c0a360',
     "string literal 'duplicate outcome name and description' (0x7bb409)",
     dict(needle=b'duplicate outcome name and description')),
    (0x7bb4e3, 21, '.rodata', 'exchange', 'rodata_lit', '0x2bdf8f0',
     "string literal 'median_risk_free_rate' (0x7bb4e3)",
     dict(needle=b'median_risk_free_rate')),
    (0x7bc3d6, 37, '.rodata', 'exchange', 'rodata_lit', '0x2c5fa80',
     "string literal 'too many active outcomes for deployer' (0x7bc3d6)",
     dict(needle=b'too many active outcomes for deployer')),
    (0x7bc3fb, 14, '.rodata', 'exchange', 'rodata_lit', '0x2c5fa80',
     "string literal 'limit exceeded' (0x7bc3fb)",
     dict(needle=b'limit exceeded')),
    (0x7becd4, 240, '.rodata', 'exchange', 'jump_table', '0x3efb050',
     'LLVM 60-entry relative switch jump table for 0x3efb050 (0x7becd4)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59), block_offsets=[908, 3938, 3536, 3735, 2887, 4479, 4789, 3836, 5092, 3197, 4991, 2679, 3098, 4690, 2273, 3637, 2073, 4140, 4890, 5715, 4380, 4581, 5497, 6114, 3405, 3306, 6508, 1865, 6212, 6311, 5193, 4039, 5295, 2375, 1964, 1647, 1756, 1209, 6410, 5606, 2989, 4271, 5925, 1107, 2171, 5396, 6937, 1412, 2477, 2778, 1009, 7035, 6836, 1311, 6607, 6705, 1546, 5824, 2578, 6027])),
    (0x7c01d8, 48, '.rodata', 'exchange', 'jump_table', '0x4030810',
     'LLVM 12-entry relative switch jump table for 0x4030810 (0x7c01d8)',
     dict(classes=(0, 1, 1, 1, 2, 1, 3, 1, 1, 4, 5, 6), block_offsets=[503, 848, 848, 848, 691, 848, 821, 848, 848, 654, 611, 558])),
    (0x7c0208, 84, '.rodata', 'exchange', 'jump_table', '0x4030810',
     'LLVM 21-entry relative switch jump table for 0x4030810 (0x7c0208)',
     dict(classes=(0, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 3, 1, 4), block_offsets=[503, 848, 848, 848, 848, 848, 848, 848, 691, 848, 848, 848, 848, 848, 848, 848, 848, 848, 654, 848, 611])),
    (0x7c071c, 44, '.rodata', 'exchange', 'jump_table', '0x40630d0',
     'LLVM 11-entry relative switch jump table for 0x40630d0 (0x7c071c)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10), block_offsets=[725, 1399, 1030, 1153, 848, 1519, 1642, 1276, 1808, 939, 1732])),
    (0x7c09fc, 92, '.rodata', 'exchange', 'jump_table', '0x407eed0',
     'LLVM 23-entry relative switch jump table for 0x407eed0 (0x7c09fc)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22), block_offsets=[647, 1721, 1329, 1509, 1013, 2022, 2336, 1600, 2608, 1228, 2516, 921, 1137, 2244, 829, 1420, 738, 1809, 2424, 2802, 1901, 2146, 2729])),
    (0x7c11d4, 88, '.rodata', 'exchange', 'jump_table', '0x40de060',
     'LLVM 22-entry relative switch jump table for 0x40de060 (0x7c11d4)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21), block_offsets=[638, 1831, 1434, 1622, 1065, 2151, 2437, 1710, 2750, 1313, 2626, 944, 1189, 2349, 848, 1526, 759, 1952, 2525, 2871, 2053, 2272])),
    (0x7c224d, 2, '.rodata', 'exchange', 'rodata_lit', '0x407eed0',
     "string literal 'dp' (0x7c224d)",
     dict(needle=b'dp')),
    (0x7c224f, 2, '.rodata', 'exchange', 'rodata_lit', '0x407eed0',
     "string literal 'du' (0x7c224f)",
     dict(needle=b'du')),
    (0x7c2251, 2, '.rodata', 'exchange', 'rodata_lit', '0x407eed0',
     "string literal 'os' (0x7c2251)",
     dict(needle=b'os')),
    (0x7c2253, 3, '.rodata', 'exchange', 'rodata_lit', '0x407eed0',
     "string literal 'pmv' (0x7c2253)",
     dict(needle=b'pmv')),
    (0x7c2256, 3, '.rodata', 'exchange', 'rodata_lit', '0x407eed0',
     "string literal 'pma' (0x7c2256)",
     dict(needle=b'pma')),
    (0x7c225a, 3, '.rodata', 'exchange', 'rodata_lit', '0x407eed0',
     "string literal 'bog' (0x7c225a)",
     dict(needle=b'bog')),
    (0x7c225d, 3, '.rodata', 'exchange', 'rodata_lit', '0x407eed0',
     "string literal 'pml' (0x7c225d)",
     dict(needle=b'pml')),
    (0x7c2260, 3, '.rodata', 'exchange', 'rodata_lit', '0x407eed0',
     "string literal 'bwo' (0x7c2260)",
     dict(needle=b'bwo')),
    (0x7c2263, 3, '.rodata', 'exchange', 'rodata_lit', '0x407eed0',
     "string literal 'mbs' (0x7c2263)",
     dict(needle=b'mbs')),
    (0x7c2bef, 15, '.rodata', 'exchange', 'rodata_lit', '0x4030810',
     "string literal 'delayed_actions' (0x7c2bef)",
     dict(needle=b'delayed_actions')),
    (0x7c2c17, 3, '.rodata', 'exchange', 'rodata_lit', '0x4030810',
     "string literal 'ldb' (0x7c2c17)",
     dict(needle=b'ldb')),
    (0x7c2c46, 11, '.rodata', 'exchange', 'rodata_lit', '0x4030810',
     "string literal 'delay_scale' (0x7c2c46)",
     dict(needle=b'delay_scale')),
    (0x7c2f5f, 3, '.rodata', 'exchange', 'rodata_lit', '0x40f0560',
     "string literal 'gpa' (0x7c2f5f)",
     dict(needle=b'gpa')),
    (0x7c2f62, 3, '.rodata', 'exchange', 'rodata_lit', '0x40f0560',
     "string literal 'gpc' (0x7c2f62)",
     dict(needle=b'gpc')),
    (0x7c2f65, 3, '.rodata', 'exchange', 'rodata_lit', '0x40f0560',
     "string literal 'pgp' (0x7c2f65)",
     dict(needle=b'pgp')),
    (0x7c2f68, 3, '.rodata', 'exchange', 'rodata_lit', '0x40f0560',
     "string literal 'prp' (0x7c2f68)",
     dict(needle=b'prp')),
    (0x7c2f6b, 3, '.rodata', 'exchange', 'rodata_lit', '0x40f0560',
     "string literal 'mdb' (0x7c2f6b)",
     dict(needle=b'mdb')),
    (0x7c3172, 2, '.rodata', 'exchange', 'rodata_lit', '0x40630d0',
     "string literal 'ln' (0x7c3172)",
     dict(needle=b'ln')),
    (0x7c3174, 2, '.rodata', 'exchange', 'rodata_lit', '0x40630d0',
     "string literal 'no' (0x7c3174)",
     dict(needle=b'no')),
    (0x7c4360, 5, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'locus' (0x7c4360)",
     dict(needle=b'locus')),
    (0x7c4365, 9, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'perp_dexs' (0x7c4365)",
     dict(needle=b'perp_dexs')),
    (0x7c436e, 10, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'spot_books' (0x7c436e)",
     dict(needle=b'spot_books')),
    (0x7c4378, 13, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'agent_tracker' (0x7c4378)",
     dict(needle=b'agent_tracker')),
    (0x7c4385, 24, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'funding_distribute_guard' (0x7c4385)",
     dict(needle=b'funding_distribute_guard')),
    (0x7c439d, 20, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'funding_update_guard' (0x7c439d)",
     dict(needle=b'funding_update_guard')),
    (0x7c43b1, 19, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'sub_account_tracker' (0x7c43b1)",
     dict(needle=b'sub_account_tracker')),
    (0x7c43c4, 19, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'allowed_liquidators' (0x7c43c4)",
     dict(needle=b'allowed_liquidators')),
    (0x7c43d7, 7, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'bridge2' (0x7c43d7)",
     dict(needle=b'bridge2')),
    (0x7c43de, 7, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'staking' (0x7c43de)",
     dict(needle=b'staking')),
    (0x7c43e5, 9, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'c_staking' (0x7c43e5)",
     dict(needle=b'c_staking')),
    (0x7c43ee, 21, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'funding_err_dur_guard' (0x7c43ee)",
     dict(needle=b'funding_err_dur_guard')),
    (0x7c4403, 30, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'max_order_distance_from_anchor' (0x7c4403)",
     dict(needle=b'max_order_distance_from_anchor')),
    (0x7c4421, 23, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'scheduled_freeze_height' (0x7c4421)",
     dict(needle=b'scheduled_freeze_height')),
    (0x7c4438, 51, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'cancel_aggressive_orders_at_open_interest...' (0x7c4438)",
     dict(needle=b'cancel_aggressive_orders_at_open_interest_cap_guard')),
    (0x7c446b, 20, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'last_hlp_cancel_time' (0x7c446b)",
     dict(needle=b'last_hlp_cancel_time')),
    (0x7c447f, 20, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'post_only_until_time' (0x7c447f)",
     dict(needle=b'post_only_until_time')),
    (0x7c4493, 22, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'post_only_until_height' (0x7c4493)",
     dict(needle=b'post_only_until_height')),
    (0x7c44a9, 17, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'spot_twap_tracker' (0x7c44a9)",
     dict(needle=b'spot_twap_tracker')),
    (0x7c44ba, 20, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'user_to_display_name' (0x7c44ba)",
     dict(needle=b'user_to_display_name')),
    (0x7c44ce, 36, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'book_empty_user_states_pruning_guard' (0x7c44ce)",
     dict(needle=b'book_empty_user_states_pruning_guard')),
    (0x7c44f2, 24, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'user_to_scheduled_cancel' (0x7c44f2)",
     dict(needle=b'user_to_scheduled_cancel')),
    (0x7c450a, 14, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'hyperliquidity' (0x7c450a)",
     dict(needle=b'hyperliquidity')),
    (0x7c4518, 13, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'spot_disabled' (0x7c4518)",
     dict(needle=b'spot_disabled')),
    (0x7c4525, 15, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'prune_agent_idx' (0x7c4525)",
     dict(needle=b'prune_agent_idx')),
    (0x7c4534, 33, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'max_hlp_withdraw_fraction_per_day' (0x7c4534)",
     dict(needle=b'max_hlp_withdraw_fraction_per_day')),
    (0x7c4555, 30, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'hlp_start_of_day_account_value' (0x7c4555)",
     dict(needle=b'hlp_start_of_day_account_value')),
    (0x7c4573, 3, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'pvs' (0x7c4573)",
     dict(needle=b'pvs')),
    (0x7c4576, 26, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'register_token_gas_auction' (0x7c4576)",
     dict(needle=b'register_token_gas_auction')),
    (0x7c4590, 23, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'perp_deploy_gas_auction' (0x7c4590)",
     dict(needle=b'perp_deploy_gas_auction')),
    (0x7c45a7, 28, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'spot_pair_deploy_gas_auction' (0x7c45a7)",
     dict(needle=b'spot_pair_deploy_gas_auction')),
    (0x7c45c3, 9, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'hyper_evm' (0x7c45c3)",
     dict(needle=b'hyper_evm')),
    (0x7c45cc, 3, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'vtg' (0x7c45cc)",
     dict(needle=b'vtg')),
    (0x7c45cf, 23, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'begin_block_logic_guard' (0x7c45cf)",
     dict(needle=b'begin_block_logic_guard')),
    (0x7c45e6, 17, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'user_to_evm_state' (0x7c45e6)",
     dict(needle=b'user_to_evm_state')),
    (0x7c45f7, 17, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'multi_sig_tracker' (0x7c45f7)",
     dict(needle=b'multi_sig_tracker')),
    (0x7c4608, 20, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'reserve_accumulators' (0x7c4608)",
     dict(needle=b'reserve_accumulators')),
    (0x7c461c, 28, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'partial_liquidation_cooldown' (0x7c461c)",
     dict(needle=b'partial_liquidation_cooldown')),
    (0x7c4638, 11, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'evm_enabled' (0x7c4638)",
     dict(needle=b'evm_enabled')),
    (0x7c4643, 25, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'validator_l1_vote_tracker' (0x7c4643)",
     dict(needle=b'validator_l1_vote_tracker')),
    (0x7c465c, 20, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'staking_link_tracker' (0x7c465c)",
     dict(needle=b'staking_link_tracker')),
    (0x7c4670, 14, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'action_delayer' (0x7c4670)",
     dict(needle=b'action_delayer')),
    (0x7c467e, 19, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'default_hip3_limits' (0x7c467e)",
     dict(needle=b'default_hip3_limits')),
    (0x7c4691, 24, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'hip3_stale_mark_px_guard' (0x7c4691)",
     dict(needle=b'hip3_stale_mark_px_guard')),
    (0x7c46a9, 20, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'disabled_precompiles' (0x7c46a9)",
     dict(needle=b'disabled_precompiles')),
    (0x7c46bd, 3, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'lvt' (0x7c46bd)",
     dict(needle=b'lvt')),
    (0x7c46c0, 13, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'hip3_no_cross' (0x7c46c0)",
     dict(needle=b'hip3_no_cross')),
    (0x7c46cd, 31, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'initial_usdc_evm_system_balance' (0x7c46cd)",
     dict(needle=b'initial_usdc_evm_system_balance')),
    (0x7c46ec, 27, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'validator_l1_stream_tracker' (0x7c46ec)",
     dict(needle=b'validator_l1_stream_tracker')),
    (0x7c4707, 31, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'user_to_evm_to_l1_wei_remaining' (0x7c4707)",
     dict(needle=b'user_to_evm_to_l1_wei_remaining')),
    (0x7c4726, 23, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'dex_abstraction_enabled' (0x7c4726)",
     dict(needle=b'dex_abstraction_enabled')),
    (0x7c473d, 3, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'hil' (0x7c473d)",
     dict(needle=b'hil')),
    (0x7c4740, 2, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'oh' (0x7c4740)",
     dict(needle=b'oh')),
    (0x7c4742, 2, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'pt' (0x7c4742)",
     dict(needle=b'pt')),
    (0x7c4744, 3, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'pmi' (0x7c4744)",
     dict(needle=b'pmi')),
    (0x7c4747, 3, '.rodata', 'exchange', 'rodata_lit', '0x3efb050',
     "string literal 'pmn' (0x7c4747)",
     dict(needle=b'pmn')),
    (0x7c49f9, 2, '.rodata', 'exchange', 'rodata_lit', '0x4102fb0',
     "string literal 'at' (0x7c49f9)",
     dict(needle=b'at')),
    (0x7c49fb, 3, '.rodata', 'exchange', 'rodata_lit', '0x40de060',
     "string literal 'ndo' (0x7c49fb)",
     dict(needle=b'ndo')),
    (0x7c49fe, 3, '.rodata', 'exchange', 'rodata_lit', '0x4102fb0',
     "string literal 'vnm' (0x7c49fe)",
     dict(needle=b'vnm')),
    (0x7c4a01, 2, '.rodata', 'exchange', 'rodata_lit', '0x4102fb0',
     "string literal 'sd' (0x7c4a01)",
     dict(needle=b'sd')),
    (0x7c4a4b, 3, '.rodata', 'exchange', 'rodata_lit', '0x40de060',
     "string literal 'nou' (0x7c4a4b)",
     dict(needle=b'nou')),
    (0x7c4a4e, 3, '.rodata', 'exchange', 'rodata_lit', '0x40de060',
     "string literal 'nqu' (0x7c4a4e)",
     dict(needle=b'nqu')),
    (0x7c4a51, 3, '.rodata', 'exchange', 'rodata_lit', '0x40de060',
     "string literal 'mut' (0x7c4a51)",
     dict(needle=b'mut')),
    (0x7c4a54, 3, '.rodata', 'exchange', 'rodata_lit', '0x40de060',
     "string literal 'uoa' (0x7c4a54)",
     dict(needle=b'uoa')),
    (0x7c4a63, 3, '.rodata', 'exchange', 'rodata_lit', '0x40de060',
     "string literal 'tem' (0x7c4a63)",
     dict(needle=b'tem')),
    (0x7c4a66, 3, '.rodata', 'exchange', 'rodata_lit', '0x40de060',
     "string literal 'dts' (0x7c4a66)",
     dict(needle=b'dts')),
    (0x7c4a69, 3, '.rodata', 'exchange', 'rodata_lit', '0x40de060',
     "string literal 'utd' (0x7c4a69)",
     dict(needle=b'utd')),
    (0x7c4a6c, 3, '.rodata', 'exchange', 'rodata_lit', '0x40de060',
     "string literal 'tto' (0x7c4a6c)",
     dict(needle=b'tto')),
    (0x7c4a6f, 3, '.rodata', 'exchange', 'rodata_lit', '0x40de060',
     "string literal 'otq' (0x7c4a6f)",
     dict(needle=b'otq')),
    (0x7c4a72, 3, '.rodata', 'exchange', 'rodata_lit', '0x40de060',
     "string literal 'ots' (0x7c4a72)",
     dict(needle=b'ots')),
    (0x7c4a75, 3, '.rodata', 'exchange', 'rodata_lit', '0x40de060',
     "string literal 'qts' (0x7c4a75)",
     dict(needle=b'qts')),
    (0x7c86b3, 15, '.rodata', 'exchange', 'rodata_lit', '0x3c04aa0',
     "string literal 'OutcomeDeployer' (0x7c86b3)",
     dict(needle=b'OutcomeDeployer')),
    (0x7c8a97, 23, '.rodata', 'exchange', 'rodata_lit', '0x420d5f0',
     "string literal 'not an outcome deployer' (0x7c8a97)",
     dict(needle=b'not an outcome deployer')),
    (0x7c8aae, 30, '.rodata', 'exchange', 'rodata_lit', '0x420de90',
     "string literal 'not an active outcome deployer' (0x7c8aae)",
     dict(needle=b'not an active outcome deployer')),
    (0x7c8ad9, 9, '.rodata', 'exchange', 'rodata_lit', '0x420ef00',
     "string literal 'order_ntl' (0x7c8ad9)",
     dict(needle=b'order_ntl')),
    (0x7c8ae2, 6, '.rodata', 'exchange', 'rodata_lit', '0x420ef00',
     "string literal 'max_px' (0x7c8ae2)",
     dict(needle=b'max_px')),
    (0x7c8ae8, 3, '.rodata', 'exchange', 'rodata_lit', '0x420eb90',
     "string literal 'ema' (0x7c8ae8)",
     dict(needle=b'ema')),
    (0x7d06af, 19, '.rodata', 'exchange', 'rodata_lit', '0x448df70',
     "string literal 'invalid template id' (0x7d06af)",
     dict(needle=b'invalid template id')),
    (0x7d2598, 68, '.rodata', 'exchange', 'rodata_lit', '0x448d7b0',
     "string literal 'named outcome template does not have the ...' (0x7d2598)",
     dict(needle=b'named outcome template does not have the question template as parent')),
    (0x7d25dc, 35, '.rodata', 'exchange', 'rodata_lit', '0x448d7b0',
     "string literal 'template is not a question template' (0x7d25dc)",
     dict(needle=b'template is not a question template')),
    (0x7d25ff, 17, '.rodata', 'exchange', 'rodata_lit', '0x448df70',
     "string literal 'template fallback' (0x7d25ff)",
     dict(needle=b'template fallback')),
    (0x7d2610, 27, '.rodata', 'exchange', 'rodata_lit', '0x448e3b0',
     "string literal 'template already registered' (0x7d2610)",
     dict(needle=b'template already registered')),
    (0x7d262b, 14, '.rodata', 'exchange', 'rodata_lit', '0x448e3b0',
     "string literal 'limit exceeded' (0x7d262b)",
     dict(needle=b'limit exceeded')),
    (0x7d2639, 45, '.rodata', 'exchange', 'rodata_lit', '0x448e890',
     "string literal 'template is not a standalone outcome temp...' (0x7d2639)",
     dict(needle=b'template is not a standalone outcome template')),
    (0x7d266f, 26, '.rodata', 'exchange', 'rodata_lit', '0x448ec10',
     "string literal 'invalid template side name' (0x7d266f)",
     dict(needle=b'invalid template side name')),
    (0x7d2689, 42, '.rodata', 'exchange', 'rodata_lit', '0x448ec10',
     "string literal 'parent template is not a question template' (0x7d2689)",
     dict(needle=b'parent template is not a question template')),
    (0x7d26c0, 18, '.rodata', 'exchange', 'rodata_lit', '0x4491be0',
     "string literal 'side name too long' (0x7d26c0)",
     dict(needle=b'side name too long')),
    (0x7d26d2, 13, '.rodata', 'exchange', 'rodata_lit', '0x448df70',
     "string literal 'name too long' (0x7d26d2)",
     dict(needle=b'name too long')),
    (0x7d27f6, 23, '.rodata', 'exchange', 'rodata_lit', '0x4492f10',
     "string literal 'unused template keyword' (0x7d27f6)",
     dict(needle=b'unused template keyword')),
    (0x7d2810, 112, '.rodata', 'exchange', 'rodata_lit', '0x4493270',
     '112-byte constant struct [0x0c00f1_u32, 0, ...] covering 0x7d2810..0x7d2870 (0x7d2810)',
     dict(needle=b'\xf1\x00\x0c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', covered_addresses=['0x7d2810', '0x7d2820', '0x7d2830', '0x7d2840', '0x7d2850', '0x7d2860', '0x7d2870'])),
    (0x7d9e5e, 2, '.rodata', 'exchange', 'rodata_lit', '0x46dbba0',
     "string literal ':]' (0x7d9e5e)",
     dict(needle=b':]')),
    (0x7da464, 14, '.rodata', 'exchange', 'rodata_lit', '0x29b0590',
     "string literal 'enum Aqav2Role' (0x7da464)",
     dict(needle=b'enum Aqav2Role')),
    (0x7db3eb, 9, '.rodata', 'exchange', 'rodata_lit', '0x448e890',
     "pointer-reached string literal 'template:' (0x7db3eb)",
     dict(needle=b'template:', pointer_reached=True)),
    (0x83cfcc, 900, '.rodata', 'exchange', 'jump_table', '0x495bae0',
     'LLVM 225-entry relative switch jump table for 0x495bae0 (0x83cfcc)',
     dict(classes=(0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 5, 0, 0, 6, 7, 8, 9, 9, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 9, 9, 9, 9, 10, 11, 12, 13, 14, 15, 16, 0), block_offsets=[165, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 265, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 5015, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 5607, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 165, 5596, 165, 165, 5665, 5459, 5428, 193, 193, 193, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 193, 193, 193, 193, 193, 5792, 5750, 5823, 5704, 5620, 5501, 5551, 165])),
    (0x83d350, 72, '.rodata', 'exchange', 'jump_table', '0x495bae0',
     'LLVM 18-entry relative switch jump table for 0x495bae0 (0x83d350)',
     dict(classes=(0, 1, 2, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 4, 5, 6, 7, 8), block_offsets=[226, 6036, 6101, 6136, 6136, 6136, 6136, 6136, 6136, 6136, 6136, 6136, 6136, 6162, 6172, 6026, 6081, 6091])),
    (0x83d398, 900, '.rodata', 'exchange', 'jump_table', '0x495bae0',
     'LLVM 225-entry relative switch jump table for 0x495bae0 (0x83d398)',
     dict(classes=(0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 5, 0, 0, 6, 7, 8, 9, 9, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 9, 9, 9, 9, 10, 11, 12, 13, 14, 15, 16, 0), block_offsets=[714, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 1012, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 3325, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 3664, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 16154, 714, 10938, 714, 714, 3938, 3615, 3499, 839, 839, 839, 714, 714, 714, 714, 714, 714, 714, 714, 714, 714, 839, 839, 839, 839, 839, 3534, 3405, 3370, 4013, 3454, 3888, 3570, 714])),
    (0x83d71c, 92, '.rodata', 'exchange', 'jump_table', '0x495bae0',
     'LLVM 23-entry relative switch jump table for 0x495bae0 (0x83d71c)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22), block_offsets=[777, 2258, 1951, 2107, 1412, 2509, 2880, 2175, 3118, 1729, 3030, 1324, 1500, 2782, 1236, 2019, 1121, 2326, 2948, 3257, 2414, 2594, 3213])),
    (0x90ec47, 2, '.rodata', 'exchange', 'rodata_lit', '0x495bae0',
     "string literal 'dp' (0x90ec47)",
     dict(needle=b'dp')),
    (0x90ec49, 2, '.rodata', 'exchange', 'rodata_lit', '0x495bae0',
     "string literal 'du' (0x90ec49)",
     dict(needle=b'du')),
    (0x90ec4b, 2, '.rodata', 'exchange', 'rodata_lit', '0x495bae0',
     "string literal 'os' (0x90ec4b)",
     dict(needle=b'os')),
    (0x90ec4d, 3, '.rodata', 'exchange', 'rodata_lit', '0x495bae0',
     "string literal 'pmv' (0x90ec4d)",
     dict(needle=b'pmv')),
    (0x90ec50, 3, '.rodata', 'exchange', 'rodata_lit', '0x495bae0',
     "string literal 'pma' (0x90ec50)",
     dict(needle=b'pma')),
    (0x90ec54, 3, '.rodata', 'exchange', 'rodata_lit', '0x495bae0',
     "string literal 'bog' (0x90ec54)",
     dict(needle=b'bog')),
    (0x90ec57, 3, '.rodata', 'exchange', 'rodata_lit', '0x495bae0',
     "string literal 'pml' (0x90ec57)",
     dict(needle=b'pml')),
    (0x90ec5a, 3, '.rodata', 'exchange', 'rodata_lit', '0x495bae0',
     "string literal 'bwo' (0x90ec5a)",
     dict(needle=b'bwo')),
    (0x90ec5d, 3, '.rodata', 'exchange', 'rodata_lit', '0x495bae0',
     "string literal 'mbs' (0x90ec5d)",
     dict(needle=b'mbs')),
    (0x915204, 28, '.rodata', 'exchange', 'jump_table', '0x4d94790',
     'LLVM 7-entry relative switch jump table for 0x4d94790 (0x915204)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6), block_offsets=[33, 419, 191, 305, 143, 533, 578])),
    (0x916b6a, 2, '.rodata', 'exchange', 'rodata_lit', '0x4d7b7d0',
     "string literal 'at' (0x916b6a)",
     dict(needle=b'at')),
    (0x916b6c, 3, '.rodata', 'exchange', 'rodata_lit', '0x4d7b7d0',
     "string literal 'vnm' (0x916b6c)",
     dict(needle=b'vnm')),
    (0x916b90, 2, '.rodata', 'exchange', 'rodata_lit', '0x4d7cf80',
     "string literal 'so' (0x916b90)",
     dict(needle=b'so')),
    (0x91d214, 20, '.rodata', 'exchange', 'jump_table', '0x5188f20',
     'LLVM 5-entry relative switch jump table for 0x5188f20 (0x91d214)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[42, 382, 282, 330, 171])),
    (0x91d228, 20, '.rodata', 'exchange', 'jump_table', '0x5189320',
     'LLVM 5-entry relative switch jump table for 0x5189320 (0x91d228)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[40, 510, 345, 424, 205])),
    (0x91d23c, 20, '.rodata', 'exchange', 'jump_table', '0x51899c0',
     'LLVM 5-entry relative switch jump table for 0x51899c0 (0x91d23c)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[37, 796, 657, 702, 385])),
    (0x91f270, 7, '.rodata', 'exchange', 'rodata_lit', '0x51833f0',
     "string literal 'running' (0x91f270)",
     dict(needle=b'running')),
    (0x91f277, 5, '.rodata', 'exchange', 'rodata_lit', '0x51833f0',
     "string literal 'error' (0x91f277)",
     dict(needle=b'error')),
    (0x91f27c, 7, '.rodata', 'exchange', 'rodata_lit', '0x51837d0',
     "string literal 'success' (0x91f27c)",
     dict(needle=b'success')),
    (0x91f2d7, 7, '.rodata', 'exchange', 'rodata_lit', '0x5188f20',
     "string literal 'totalSz' (0x91f2d7)",
     dict(needle=b'totalSz')),
    (0x91f2de, 5, '.rodata', 'exchange', 'rodata_lit', '0x5188f20',
     "string literal 'avgPx' (0x91f2de)",
     dict(needle=b'avgPx')),
    (0x91f2e3, 7, '.rodata', 'exchange', 'rodata_lit', '0x5188f20',
     "string literal 'resting' (0x91f2e3)",
     dict(needle=b'resting')),
    (0x91f2ea, 14, '.rodata', 'exchange', 'rodata_lit', '0x5188f20',
     "string literal 'waitingForFill' (0x91f2ea)",
     dict(needle=b'waitingForFill')),
    (0x9269fc, 16, '.rodata', 'exchange', 'jump_table', '0x54a9c70',
     'LLVM 4-entry relative switch jump table for 0x54a9c70 (0x9269fc)',
     dict(classes=(0, 1, 2, 3), block_offsets=[10080, 10030, 10048, 10269])),
    (0x926a0c, 16, '.rodata', 'exchange', 'jump_table', '0x54b66b0',
     'LLVM 4-entry relative switch jump table for 0x54b66b0 (0x926a0c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[9808, 9758, 9776, 9997])),
    (0x926bd0, 28, '.rodata', 'exchange', 'jump_table', '0x5589950',
     'LLVM 7-entry relative switch jump table for 0x5589950 (0x926bd0)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6), block_offsets=[58, 358, 211, 280, 146, 475, 579])),
    (0x926bec, 28, '.rodata', 'exchange', 'jump_table', '0x558a600',
     'LLVM 7-entry relative switch jump table for 0x558a600 (0x926bec)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6), block_offsets=[58, 358, 211, 280, 146, 475, 579])),
    (0x926c08, 72, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 18-entry relative switch jump table for 0x55aca20 (0x926c08)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 7, 7, 3, 8, 9, 3, 10, 11, 12), block_offsets=[253, 253, 795, 611, 820, 815, 1393, 454, 78, 78, 78, 820, 1241, 302, 820, 606, 279, 845])),
    (0x926c50, 16, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 4-entry relative switch jump table for 0x55aca20 (0x926c50)',
     dict(classes=(0, 1, 2, 3), block_offsets=[2729, 2890, 2806, 2816])),
    (0x926c60, 72, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 18-entry relative switch jump table for 0x55aca20 (0x926c60)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16), block_offsets=[1031, 1031, 1234, 3237, 3293, 3301, 3265, 3309, 3257, 3305, 3249, 3311, 3253, 3297, 3245, 3261, 3241, 3269])),
    (0x926ca8, 72, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 18-entry relative switch jump table for 0x55aca20 (0x926ca8)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17), block_offsets=[4426, 6869, 5959, 6364, 5090, 7501, 8206, 6483, 8967, 5576, 8584, 4967, 5196, 7832, 4936, 6072, 4813, 7281])),
    (0x926cf0, 72, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 18-entry relative switch jump table for 0x55aca20 (0x926cf0)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19902])),
    (0x926d38, 72, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 18-entry relative switch jump table for 0x55aca20 (0x926d38)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19902, 19260])),
    (0x926d80, 72, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 18-entry relative switch jump table for 0x55aca20 (0x926d80)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 19902, 19052, 19260])),
    (0x926dc8, 16, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 4-entry relative switch jump table for 0x55aca20 (0x926dc8)',
     dict(classes=(0, 1, 2, 3), block_offsets=[14910, 14917, 16878, 16949])),
    (0x926dd8, 72, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 18-entry relative switch jump table for 0x55aca20 (0x926dd8)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 19902, 18398, 19052, 19260])),
    (0x926e20, 72, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 18-entry relative switch jump table for 0x55aca20 (0x926e20)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 19902, 18376, 18398, 19052, 19260])),
    (0x926e68, 72, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 18-entry relative switch jump table for 0x55aca20 (0x926e68)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 19902, 18574, 18376, 18398, 19052, 19260])),
    (0x926eb0, 72, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 18-entry relative switch jump table for 0x55aca20 (0x926eb0)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19902, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x926ef8, 72, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 18-entry relative switch jump table for 0x55aca20 (0x926ef8)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 19902, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x926f40, 72, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 18-entry relative switch jump table for 0x55aca20 (0x926f40)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 19902, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x926f88, 72, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 18-entry relative switch jump table for 0x55aca20 (0x926f88)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 19902, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x926fd0, 72, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 18-entry relative switch jump table for 0x55aca20 (0x926fd0)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 19902, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x927018, 72, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 18-entry relative switch jump table for 0x55aca20 (0x927018)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 19902, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x927060, 72, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 18-entry relative switch jump table for 0x55aca20 (0x927060)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19902, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x9270a8, 72, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 18-entry relative switch jump table for 0x55aca20 (0x9270a8)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19902, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x9270f0, 72, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 18-entry relative switch jump table for 0x55aca20 (0x9270f0)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16), block_offsets=[3774, 3774, 15900, 19902, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x927138, 72, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 18-entry relative switch jump table for 0x55aca20 (0x927138)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 19902, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x927180, 72, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 18-entry relative switch jump table for 0x55aca20 (0x927180)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 3, 14, 15, 16), block_offsets=[3774, 19902, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x9271c8, 68, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 17-entry relative switch jump table for 0x55aca20 (0x9271c8)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16), block_offsets=[22700, 22894, 23326, 23180, 22831, 23577, 23479, 23451, 23419, 23403, 23310, 23214, 23153, 23125, 23106, 22713, 23509])),
    (0x92720c, 72, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 18-entry relative switch jump table for 0x55aca20 (0x92720c)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 3, 14, 15, 16), block_offsets=[19902, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x927254, 72, '.rodata', 'exchange', 'jump_table', '0x55aca20',
     'LLVM 18-entry relative switch jump table for 0x55aca20 (0x927254)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x92729c, 72, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 18-entry relative switch jump table for 0x55b2720 (0x92729c)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 7, 7, 3, 8, 9, 3, 10, 11, 12), block_offsets=[253, 253, 795, 611, 820, 815, 1393, 454, 78, 78, 78, 820, 1241, 302, 820, 606, 279, 845])),
    (0x9272e4, 16, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 4-entry relative switch jump table for 0x55b2720 (0x9272e4)',
     dict(classes=(0, 1, 2, 3), block_offsets=[2729, 2890, 2806, 2816])),
    (0x9272f4, 72, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 18-entry relative switch jump table for 0x55b2720 (0x9272f4)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16), block_offsets=[1031, 1031, 1234, 3237, 3293, 3301, 3265, 3309, 3257, 3305, 3249, 3311, 3253, 3297, 3245, 3261, 3241, 3269])),
    (0x92733c, 72, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 18-entry relative switch jump table for 0x55b2720 (0x92733c)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17), block_offsets=[4426, 6869, 5959, 6364, 5090, 7501, 8206, 6483, 8967, 5576, 8584, 4967, 5196, 7832, 4936, 6072, 4813, 7281])),
    (0x927384, 72, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 18-entry relative switch jump table for 0x55b2720 (0x927384)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19902])),
    (0x9273cc, 72, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 18-entry relative switch jump table for 0x55b2720 (0x9273cc)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19902, 19260])),
    (0x927414, 72, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 18-entry relative switch jump table for 0x55b2720 (0x927414)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 19902, 19052, 19260])),
    (0x92745c, 16, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 4-entry relative switch jump table for 0x55b2720 (0x92745c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[14910, 14917, 16878, 16949])),
    (0x92746c, 72, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 18-entry relative switch jump table for 0x55b2720 (0x92746c)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 19902, 18398, 19052, 19260])),
    (0x9274b4, 72, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 18-entry relative switch jump table for 0x55b2720 (0x9274b4)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 19902, 18376, 18398, 19052, 19260])),
    (0x9274fc, 72, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 18-entry relative switch jump table for 0x55b2720 (0x9274fc)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 19902, 18574, 18376, 18398, 19052, 19260])),
    (0x927544, 72, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 18-entry relative switch jump table for 0x55b2720 (0x927544)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19902, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x92758c, 72, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 18-entry relative switch jump table for 0x55b2720 (0x92758c)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 19902, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x9275d4, 72, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 18-entry relative switch jump table for 0x55b2720 (0x9275d4)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 19902, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x92761c, 72, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 18-entry relative switch jump table for 0x55b2720 (0x92761c)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 19902, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x927664, 72, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 18-entry relative switch jump table for 0x55b2720 (0x927664)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 19902, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x9276ac, 72, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 18-entry relative switch jump table for 0x55b2720 (0x9276ac)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 19902, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x9276f4, 72, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 18-entry relative switch jump table for 0x55b2720 (0x9276f4)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19902, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x92773c, 72, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 18-entry relative switch jump table for 0x55b2720 (0x92773c)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19902, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x927784, 72, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 18-entry relative switch jump table for 0x55b2720 (0x927784)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16), block_offsets=[3774, 3774, 15900, 19902, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x9277cc, 72, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 18-entry relative switch jump table for 0x55b2720 (0x9277cc)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 19902, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x927814, 72, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 18-entry relative switch jump table for 0x55b2720 (0x927814)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 3, 14, 15, 16), block_offsets=[3774, 19902, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x92785c, 68, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 17-entry relative switch jump table for 0x55b2720 (0x92785c)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16), block_offsets=[22700, 22894, 23326, 23180, 22831, 23577, 23479, 23451, 23419, 23403, 23310, 23214, 23153, 23125, 23106, 22713, 23509])),
    (0x9278a0, 72, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 18-entry relative switch jump table for 0x55b2720 (0x9278a0)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 3, 14, 15, 16), block_offsets=[19902, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x9278e8, 72, '.rodata', 'exchange', 'jump_table', '0x55b2720',
     'LLVM 18-entry relative switch jump table for 0x55b2720 (0x9278e8)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2, 13, 14, 15), block_offsets=[3774, 3774, 15900, 18376, 19170, 19238, 18685, 18942, 18648, 18905, 18611, 19116, 18795, 18574, 18376, 18398, 19052, 19260])),
    (0x927a90, 52, '.rodata', 'exchange', 'jump_table', '0x55cfe90',
     'LLVM 13-entry relative switch jump table for 0x55cfe90 (0x927a90)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12), block_offsets=[103, 1312, 926, 1047, 308, 1354, 1396, 1165, 1687, 454, 1510, 145, 425])),
    (0x927ac4, 52, '.rodata', 'exchange', 'jump_table', '0x55d1ff0',
     'LLVM 13-entry relative switch jump table for 0x55d1ff0 (0x927ac4)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12), block_offsets=[103, 1312, 926, 1047, 308, 1354, 1396, 1165, 1687, 454, 1510, 145, 425])),
    (0x927de8, 20, '.rodata', 'exchange', 'jump_table', '0x5601e50',
     'LLVM 5-entry relative switch jump table for 0x5601e50 (0x927de8)',
     dict(classes=(0, 1, 2, 3, 2), block_offsets=[2356, 2348, 2328, 2338, 2328])),
    (0x927dfc, 20, '.rodata', 'exchange', 'jump_table', '0x5601e50',
     'LLVM 5-entry relative switch jump table for 0x5601e50 (0x927dfc)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[4224, 4300, 4262, 4281, 4243])),
    (0x927e10, 20, '.rodata', 'exchange', 'jump_table', '0x5601e50',
     'LLVM 5-entry relative switch jump table for 0x5601e50 (0x927e10)',
     dict(classes=(0, 1, 2, 3, 2), block_offsets=[5673, 5683, 5653, 5663, 5653])),
    (0x927e24, 20, '.rodata', 'exchange', 'jump_table', '0x5605ee0',
     'LLVM 5-entry relative switch jump table for 0x5605ee0 (0x927e24)',
     dict(classes=(0, 1, 2, 3, 2), block_offsets=[2340, 2332, 2312, 2322, 2312])),
    (0x927e38, 20, '.rodata', 'exchange', 'jump_table', '0x5605ee0',
     'LLVM 5-entry relative switch jump table for 0x5605ee0 (0x927e38)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[4168, 4244, 4206, 4225, 4187])),
    (0x927e4c, 20, '.rodata', 'exchange', 'jump_table', '0x5605ee0',
     'LLVM 5-entry relative switch jump table for 0x5605ee0 (0x927e4c)',
     dict(classes=(0, 1, 2, 3, 2), block_offsets=[5538, 5548, 5518, 5528, 5518])),
    (0x928c44, 20, '.rodata', 'exchange', 'rodata_lit', '0x55cbcc0',
     '20-byte [0xff; 20] H160 address constant (0x928c44)',
     dict(needle=b'\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff')),
    (0x929a63, 21, '.rodata', 'exchange', 'rodata_lit', '0x5601e50',
     "string literal 'Uint conversion error' (0x929a63)",
     dict(needle=b'Uint conversion error')),
    (0x929d54, 20, '.rodata', 'exchange', 'rodata_lit', '0x54a9c70',
     '20-byte H160 address constant 0xa150...b0a0 (0x929d54)',
     dict(needle=b'\xa1P\x99\xa3\x0b\xbf.h\x94-oLC\xd7\r\x04\xfa\xea\xb0\xa0')),
    (0x929d68, 20, '.rodata', 'exchange', 'rodata_lit', '0x54a9c70',
     '20-byte H160 address constant 0xdfc2...f303 (0x929d68)',
     dict(needle=b'\xdf\xc2K\x07{\xc1BZ\xd1\xde\xa7[\xcbo\x81X\xe1\r\xf3\x03')),
    (0x929db8, 18, '.rodata', 'exchange', 'rodata_lit', '0x54a9c70',
     "string literal 'distribute_funding' (0x929db8)",
     dict(needle=b'distribute_funding')),
    (0x929dca, 23, '.rodata', 'exchange', 'rodata_lit', '0x54a9c70',
     "string literal 'apply_bole_liquidations' (0x929dca)",
     dict(needle=b'apply_bole_liquidations')),
    (0x929de1, 20, '.rodata', 'exchange', 'rodata_lit', '0x54a9c70',
     '20-byte [0xbb; 20] H160 address constant (0x929de1)',
     dict(needle=b'\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb')),
    (0x929df5, 20, '.rodata', 'exchange', 'rodata_lit', '0x54a9c70',
     "string literal 'update_funding_rates' (0x929df5)",
     dict(needle=b'update_funding_rates')),
    (0x929e09, 20, '.rodata', 'exchange', 'rodata_lit', '0x54a9c70',
     '20-byte H160 system address 7 constant (0x929e09)',
     dict(needle=b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x07')),
    (0x929e1d, 27, '.rodata', 'exchange', 'rodata_lit', '0x54a9c70',
     "string literal 'refresh_hip3_stale_mark_pxs' (0x929e1d)",
     dict(needle=b'refresh_hip3_stale_mark_pxs')),
    (0x929e38, 28, '.rodata', 'exchange', 'rodata_lit', '0x54a9c70',
     "string literal 'prune_book_empty_user_states' (0x929e38)",
     dict(needle=b'prune_book_empty_user_states')),
    (0x929e54, 34, '.rodata', 'exchange', 'rodata_lit', '0x54a9c70',
     "string literal 'cancel_aggressive_orders_at_oi_cap' (0x929e54)",
     dict(needle=b'cancel_aggressive_orders_at_oi_cap')),
    (0x929e76, 34, '.rodata', 'exchange', 'rodata_lit', '0x54a9c70',
     "string literal 'refresh_main_perp_dex_stale_oracle' (0x929e76)",
     dict(needle=b'refresh_main_perp_dex_stale_oracle')),
    (0x929eba, 20, '.rodata', 'exchange', 'rodata_lit', '0x54efca0',
     '20-byte H160 burn address 0x0000...dead constant (0x929eba)',
     dict(needle=b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xde\xad')),
    (0x929eea, 46, '.rodata', 'exchange', 'rodata_lit', '0x55aca20',
     "string literal 'all assets must be halted before disablin...' covering 3 refs (0x929eea)",
     dict(needle=b'all assets must be halted before disabling dex', covered_addresses=['0x929eea', '0x929efa', '0x929f08'])),
    (0x929f18, 30, '.rodata', 'exchange', 'rodata_lit', '0x55aca20',
     "string literal 'already disabled by validators' covering 2 refs (0x929f18)",
     dict(needle=b'already disabled by validators', covered_addresses=['0x929f18', '0x929f26'])),
    (0x929f36, 41, '.rodata', 'exchange', 'rodata_lit', '0x55aca20',
     "string literal 'already disabled by quote token migration' covering 3 refs (0x929f36)",
     dict(needle=b'already disabled by quote token migration', covered_addresses=['0x929f36', '0x929f46', '0x929f4f'])),
    (0x929f5f, 26, '.rodata', 'exchange', 'rodata_lit', '0x55ba650',
     "string literal 'cross margin not supported' covering 2 refs (0x929f5f)",
     dict(needle=b'cross margin not supported', covered_addresses=['0x929f5f', '0x929f69'])),
    (0x929f79, 75, '.rodata', 'exchange', 'rodata_lit', '0x55ba650',
     "string literal 'Cannot change normal margin mode to stric...' covering 5 refs (0x929f79)",
     dict(needle=b'Cannot change normal margin mode to strict isolated or no cross margin mode', covered_addresses=['0x929f79', '0x929f89', '0x929f99', '0x929fa9', '0x929fb4'])),
    (0x929fc4, 44, '.rodata', 'exchange', 'rodata_lit', '0x55aca20',
     "string literal 'can only change perp annotation once per day' covering 3 refs (0x929fc4)",
     dict(needle=b'can only change perp annotation once per day', covered_addresses=['0x929fc4', '0x929fd4', '0x929fe0'])),
    (0x92a068, 28, '.rodata', 'exchange', 'rodata_lit', '0x55bef10',
     "string literal 'externalPerpPxs missing perp' covering 2 refs (0x92a068)",
     dict(needle=b'externalPerpPxs missing perp', covered_addresses=['0x92a068', '0x92a074'])),
    (0x92a084, 31, '.rodata', 'exchange', 'rodata_lit', '0x55c3680',
     "string literal 'quote token has empty book side' (0x92a084)",
     dict(needle=b'quote token has empty book side')),
    (0x92a0a3, 34, '.rodata', 'exchange', 'rodata_lit', '0x55c3680',
     "string literal 'can deploy at most one quote token' (0x92a0a3)",
     dict(needle=b'can deploy at most one quote token')),
    (0x92a0c5, 31, '.rodata', 'exchange', 'rodata_lit', '0x55c3680',
     "string literal 'quote token must have USDC pair' (0x92a0c5)",
     dict(needle=b'quote token must have USDC pair')),
    (0x92a0e4, 156, '.rodata', 'exchange', 'rodata_lit', '0x55c6460',
     "string literal 'Finalization must be sent by the deployer...' (0x92a0e4)",
     dict(needle=b'Finalization must be sent by the deployer of the HyperEVM contract, and `nonce` field must be the nonce used by the HyperEVM contract deployment transaction')),
    (0x92a180, 56, '.rodata', 'exchange', 'rodata_lit', '0x55c6460',
     "string literal 'First storage slot of EVM contract does n...' (0x92a180)",
     dict(needle=b'First storage slot of EVM contract does not match sender')),
    (0x92a1b8, 18, '.rodata', 'exchange', 'rodata_lit', '0x55c6460',
     "string literal 'HyperCore deployer' (0x92a1b8)",
     dict(needle=b'HyperCore deployer')),
    (0x92a1ca, 57, '.rodata', 'exchange', 'rodata_lit', '0x55c6460',
     "string literal 'Custom storage slot of EVM contract does ...' (0x92a1ca)",
     dict(needle=b'Custom storage slot of EVM contract does not match sender')),
    (0x92a203, 28, '.rodata', 'exchange', 'rodata_lit', '0x55c6460',
     "string literal 'Pending EVM contract missing' (0x92a203)",
     dict(needle=b'Pending EVM contract missing')),
    (0x92a262, 27, '.rodata', 'exchange', 'rodata_lit', '0x55c19f0',
     "string literal 'Native token already exists' (0x92a262)",
     dict(needle=b'Native token already exists')),
    (0x92a2cc, 35, '.rodata', 'exchange', 'rodata_lit', '0x55cbcc0',
     "string literal 'could not convert perp usdc to spot' (0x92a2cc)",
     dict(needle=b'could not convert perp usdc to spot')),
    (0x92a314, 59, '.rodata', 'exchange', 'rodata_lit', '0x55c8fe0',
     "string literal 'at most 10000 genesis users and 2 anchor ...' (0x92a314)",
     dict(needle=b'at most 10000 genesis users and 2 anchor tokens are allowed')),
    (0x92a34f, 49, '.rodata', 'exchange', 'rodata_lit', '0x55c8fe0',
     "string literal 'vaults and subaccounts are not allowed in...' (0x92a34f)",
     dict(needle=b'vaults and subaccounts are not allowed in genesis')),
    (0x92a380, 24, '.rodata', 'exchange', 'rodata_lit', '0x55c8fe0',
     "string literal 'missing token max_supply' (0x92a380)",
     dict(needle=b'missing token max_supply')),
    (0x92a3be, 24, '.rodata', 'exchange', 'rodata_lit', '0x55d4150',
     "string literal 'invalid settlement price' (0x92a3be)",
     dict(needle=b'invalid settlement price')),
    (0x92a3fd, 19, '.rodata', 'exchange', 'rodata_lit', '0x55cfe90',
     "string literal 'invalid description' (0x92a3fd)",
     dict(needle=b'invalid description')),
    (0x92a410, 12, '.rodata', 'exchange', 'rodata_lit', '0x55cfe90',
     "string literal 'invalid name' (0x92a410)",
     dict(needle=b'invalid name')),
    (0x92a41c, 23, '.rodata', 'exchange', 'rodata_lit', '0x55cfe90',
     "string literal 'invalid settle outcomes' (0x92a41c)",
     dict(needle=b'invalid settle outcomes')),
    (0x92a433, 55, '.rodata', 'exchange', 'rodata_lit', '0x55d46f0',
     "string literal 'question settlement must include all rema...' (0x92a433)",
     dict(needle=b'question settlement must include all remaining outcomes')),
    (0x92a46a, 38, '.rodata', 'exchange', 'rodata_lit', '0x55d46f0',
     "string literal 'question settlement must have a winner' (0x92a46a)",
     dict(needle=b'question settlement must have a winner')),
    (0x92a490, 51, '.rodata', 'exchange', 'rodata_lit', '0x55d46f0',
     "string literal 'question outcomes must be settled to exac...' (0x92a490)",
     dict(needle=b'question outcomes must be settled to exactly 0 or 1')),
    (0x92a4c3, 36, '.rodata', 'exchange', 'rodata_lit', '0x55d46f0',
     "string literal 'invalid question settlement fraction' (0x92a4c3)",
     dict(needle=b'invalid question settlement fraction')),
    (0x92a4e7, 35, '.rodata', 'exchange', 'rodata_lit', '0x55d46f0',
     "string literal 'invalid question settlement outcome' (0x92a4e7)",
     dict(needle=b'invalid question settlement outcome')),
    (0x92a51d, 28, '.rodata', 'exchange', 'rodata_lit', '0x55dad50',
     "string literal 'min staking duration not met' (0x92a51d)",
     dict(needle=b'min staking duration not met')),
    (0x92a539, 28, '.rodata', 'exchange', 'rodata_lit', '0x55dad50',
     "string literal 'deployer has active outcomes' (0x92a539)",
     dict(needle=b'deployer has active outcomes')),
    (0x92a555, 38, '.rodata', 'exchange', 'rodata_lit', '0x55db650',
     "string literal 'duplicate outcome name and description' (0x92a555)",
     dict(needle=b'duplicate outcome name and description')),
    (0x92a57b, 27, '.rodata', 'exchange', 'rodata_lit', '0x55dcf10',
     "string literal 'incorrect question deployer' (0x92a57b)",
     dict(needle=b'incorrect question deployer')),
    (0x92a596, 21, '.rodata', 'exchange', 'rodata_lit', '0x55aca20',
     "string literal 'perp DEX not disabled' (0x92a596)",
     dict(needle=b'perp DEX not disabled')),
    (0x92a5ab, 25, '.rodata', 'exchange', 'rodata_lit', '0x55aca20',
     "string literal 'perp DEX already migrated' covering 2 refs (0x92a5ab)",
     dict(needle=b'perp DEX already migrated', covered_addresses=['0x92a5ab', '0x92a5b4'])),
    (0x92b428, 40, '.rodata', 'exchange', 'rodata_lit', '0x5601e50',
     '[u64; 5] field-offset table [112, 104, 120, 136, 120] (0x92b428)',
     dict(needle=b'p\x00\x00\x00\x00\x00\x00\x00h\x00\x00\x00\x00\x00\x00\x00x\x00\x00\x00\x00\x00\x00\x00\x88\x00\x00\x00\x00\x00\x00\x00x\x00\x00\x00\x00\x00\x00\x00')),
    (0x9362a8, 12, '.rodata', 'exchange', 'rodata_lit', '0x5582180',
     'chrono::NaiveDateTime::UNIX_EPOCH [0x00f6401a_u32, 0, 0] covering 0x9362a8 & 0x9362b0 (0x9362a8)',
     dict(needle=b'\x1a@\xf6\x00\x00\x00\x00\x00\x00\x00\x00\x00', covered_addresses=['0x9362a8', '0x9362b0'])),
    (0x93a3e8, 1, '.rodata', 'exchange', 'rodata_lit', '0x5a09b00',
     "string literal 'P' (0x93a3e8)",
     dict(needle=b'P')),
    (0x93a3e9, 2, '.rodata', 'exchange', 'rodata_lit', '0x5a09b00',
     "string literal 'pc' (0x93a3e9)",
     dict(needle=b'pc')),
    (0x93a3eb, 1, '.rodata', 'exchange', 'rodata_lit', '0x5a09530',
     "string literal 'M' (0x93a3eb)",
     dict(needle=b'M')),
    (0x93a3ed, 1, '.rodata', 'exchange', 'rodata_lit', '0x5a09b00',
     "string literal 'l' (0x93a3ed)",
     dict(needle=b'l')),
    (0x93a3ee, 1, '.rodata', 'exchange', 'rodata_lit', '0x5a09b00',
     "string literal 'y' (0x93a3ee)",
     dict(needle=b'y')),
    (0x6424bb0, 32, '.data.rel.ro', 'exchange', 'relro_vtable', '0x1e7f640',
     'dyn Trait 1-method vtable (drop=none, size=0, align=1) (0x6424bb0)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 37882560}], vtable_key='vt1_d0_s0_a1')),
    (0x6437a20, 24, '.data.rel.ro', 'exchange', 'relro_loc', '0x2bdf8f0',
     'core::panic::Location .../hashbrown-0.15.2/src/raw/mod.rs:2505:9 (0x6437a20)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4438273}], loc_key='loc_hashbrown_raw')),
    (0x6443cc0, 24, '.data.rel.ro', 'exchange', 'relro_loc', '0x2c71eb0',
     'core::panic::Location l1/src/evm/hyper_evm.rs:120:17 (0x6443cc0)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4435338}], loc_key='loc_hyper_evm_120')),
    (0x644dd18, 32, '.data.rel.ro', 'exchange', 'relro_vtable', '0x2c57090',
     'dyn Trait 1-method vtable (drop=some, size=112, align=16) (0x644dd18)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 46747392}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 74381008}], vtable_key='vt1_d1_s112_a16')),
    (0x6480980, 32, '.data.rel.ro', 'exchange', 'relro_vtable', '0x40630d0',
     'dyn Trait 1-method vtable (drop=none, size=0, align=1) (0x6480980)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 69375200}], vtable_key='vt1_d0_s0_a1')),
    (0x6492f20, 16, '.data.rel.ro', 'exchange', 'relro_str_slice', '0x448e890',
     "&'static str fat pointer (len=9) (0x6492f20)",
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 8238059}], str_len=9)),
    (0x649ebf8, 24, '.data.rel.ro', 'exchange', 'relro_loc', '0x54a9c70',
     'core::panic::Location .../hashbrown-0.15.2/src/raw/mod.rs:2505:9 (0x649ebf8)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4438273}], loc_key='loc_hashbrown_raw')),
    (0x64aa1d8, 24, '.data.rel.ro', 'exchange', 'relro_loc', '0x5601e50',
     'core::panic::Location l1/src/evm/hyper_evm.rs:182:62 (0x64aa1d8)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4435338}], loc_key='loc_hyper_evm_182')),
]

POINTER_ONLY_SPECS = [
    (0x64a98c0, 40, ['exchange'], 'bytes_vtable_5', '0x5601e50', 'text', ['0x564b4e0', '0x161be20', '0x161bd80', '0x564b500', '0x564b4d0'],
     'Rule-4 pointer-only 40-byte .data.rel.ro (bytes_vtable_5) for 0x5601e50 (0x64a98c0)'),
    (0x64ab8b0, 32, ['exchange'], 'str_ptr_4', '0x543ef80', 'rodata', ['0x457d00', '0x457b00', '0x457f00', '0x457d00'],
     'Rule-4 pointer-only 32-byte .data.rel.ro (str_ptr_4) for 0x543ef80 (0x64ab8b0)'),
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
            if s[1] == 2:  # SHT_SYMTAB
                raw = self.sec_bytes(idx)
                _st_name, _st_info, _st_other, st_shndx, st_value, _st_size = struct.unpack_from("<IBBHQQ", raw, sym_idx * 24)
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
    with tempfile.TemporaryDirectory(prefix=f"w5f_data_{label}_") as td:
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
            [rustc, *RUSTC_FLAGS, "--crate-name=data_closure_w5f", str(HERE / "src.rs"), "-o", str(src_o)],
            cwd=td_p, env=env, capture_output=True, text=True,
        )
        check(r.returncode == 0, f"rustc src.rs ({label}) failed: {r.stderr[-1000:]}")
        out["src"] = src_o.read_bytes()

        for key, src_name, leaf_name, remap_dst in LOC_UNITS:
            ldir = td_p / f"dir_{key}"
            ldir.mkdir()
            lrs = ldir / leaf_name
            lrs.write_bytes((HERE / src_name).read_bytes())
            lo = td_p / f"{key}.o"
            r = subprocess.run(
                [
                    rustc, *RUSTC_FLAGS,
                    f"--remap-path-prefix={ldir}={remap_dst}",
                    f"--crate-name={key}", str(lrs), "-o", str(lo),
                ],
                cwd=td_p, env=env, capture_output=True, text=True,
            )
            check(r.returncode == 0, f"rustc {src_name} ({label}) failed: {r.stderr[-1000:]}")
            out[key] = lo.read_bytes()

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
    loc_objs = {k: ElfObj(objs_a[k]) for k, *_ in LOC_UNITS}

    src_ro = [(nm, obj_src.sec_bytes(i), obj_src.relas_for(i)) for i, nm in enumerate(obj_src.names) if nm.startswith(".rodata")]
    src_relro = [(nm, obj_src.sec_bytes(i), obj_src.relas_for(i)) for i, nm in enumerate(obj_src.names) if nm.startswith(".data.rel.ro")]

    compiled_jt_classes = {}
    for nm, sb, rels in src_ro:
        if len(sb) > 0 and len(sb) % 4 == 0 and len(rels) == len(sb) // 4:
            keys = []
            for ro_o, sym, _rt, ra in sorted(rels):
                shndx, sval = obj_src.sym_key(sym)
                keys.append((shndx, sval + ra - ro_o))
            uniq = {}
            cls = tuple(uniq.setdefault(k, len(uniq)) for k in keys)
            compiled_jt_classes[cls] = nm

    relro_index = {}
    for nm, sb, rels in src_relro:
        offs = tuple(sorted(r[0] for r in rels))
        relro_index.setdefault((len(sb), offs, sb), nm)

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

    loc_map = {}
    for lkey, unit_key, src_name, llc in LOC_TARGETS:
        lo = loc_objs[unit_key]
        hit = None
        for i, nm in enumerate(lo.names):
            if nm.startswith(".data.rel.ro") and lo.sh[i][5] == 24:
                sb = lo.sec_bytes(i)
                rels = lo.relas_for(i)
                if len(rels) == 1 and rels[0][0] == 0 and struct.unpack_from("<QII", sb, 8) == llc:
                    hit = (sb, nm, src_name)
                    break
        check(hit is not None, f"{unit_key}.o missing Location{llc}")
        loc_map[lkey] = hit

    he_ro = [loc_objs["loc_hyper_evm"].sec_bytes(i) for i, nm in enumerate(loc_objs["loc_hyper_evm"].names) if nm.startswith(".rodata")]
    for sva, swant in SIBLING_WAVE5_RODATA.items():
        check(any(swant in sb for sb in he_ro), f"loc_hyper_evm.o .rodata missing sibling target {sva:#x}")

    data_bin = bytearray()
    records = []
    shard_windows = []

    for idx, (va, size, sec_nm, comp_nm, kind, ref_fn, label, extra) in enumerate(SHARD_SPECS):
        rec_id = f"node115-w5f-data-{comp_nm}-{va:x}"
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
            check(cls in compiled_jt_classes, f"src.o missing relative LUT class {cls} for {va:#x}")
            t_addrs = extra["target_addrs"]
            check(len(t_addrs) * 4 == size, f"rel_lut size mismatch for {va:#x}")
            comp = b"".join(struct.pack("<i", ta - va) for ta in t_addrs)
            compiled_sec = compiled_jt_classes[cls]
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
            "id": f"node115-w5f-ptronly-{va:x}",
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
        "components": ["exchange"],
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
            flip_pos = 8 if sec_nm == ".data.rel.ro" else (sz - 1)
            src[flip_pos] ^= 1
        check(sha256_bytes(tgt) == rec["target_body_sha256"], f"target sha mismatch at {va:#x}")
        check(w["target_body_sha256"] == rec["target_body_sha256"], f"shard target sha mismatch at {va:#x}")
        check(w["source"]["body_sha256"] == rec["source_body_sha256"], f"shard source sha mismatch at {va:#x}")

        relocs = list(rec["relocations"] or [])
        if drop_reloc_idx == idx:
            relocs = relocs[:-1]
        if bad_addend_idx == idx and relocs:
            relocs = [dict(relocs[0], addend=relocs[0]["addend"] + 1)] + relocs[1:]

        if sec_nm == ".data.rel.ro":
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
                elif span_contains(all_data_spans, ra):
                    pass
                elif ra in SIBLING_WAVE5_RODATA:
                    ro_s = secs[".rodata"]
                    swant = SIBLING_WAVE5_RODATA[ra]
                    sib_off = ro_s["offset"] + (ra - ro_s["address"])
                    check(raw[sib_off : sib_off + len(swant)] == swant, f"sibling .rodata target {ra:#x} bytes mismatch")
                else:
                    raise ValueError(f"FAIL: data target {ra:#x} at {va:#x} not covered")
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
    existing_va = ctx["other_spans"][0][0]

    controls = [
        ("flip_rodata_literal", dict(flip_idx=str_i)),
        ("flip_rodata_jump_table", dict(flip_idx=jt_i)),
        ("flip_rodata_rel_lut", dict(flip_idx=lut_i)),
        ("flip_relro_non_reloc_byte", dict(flip_idx=rel_i)),
        ("bad_rela_dyn_addend", dict(bad_addend_idx=rel_i)),
        ("drop_relro_reloc", dict(drop_reloc_idx=rel_i)),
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
