#!/usr/bin/env python3
"""RE-002 #11363 node #115: Wave 5 Track B Part 3 (`evm` #3918) data closure verifier (pure stdlib).

Static parsing only; never executes artifacts/node/115/hl-node.
Compiles clean `#![forbid(unsafe_code)]` Rust 1.95.0 probes (`src.rs` + 7 `loc_*.rs`)
for `x86_64-unknown-linux-gnu` twice from scratch in isolated offline temporary
directories (proving pass A == pass B determinism) with zero Cargo, zero
crates.io dependencies, and zero target byte transplantation.

Covers all 49 remaining Rule-4-eligible uncovered direct data refs in `evm` (#3918)
plus 6 pointer-reached `core::panic::Location` filename strings (53 compiled objects,
1,465 B, 21 .rela.dyn slots across .rodata, .data.rel.ro, and .data), strictly
disjoint from all 774 `bdf0209e0` wired shards plus `w5` and `w5b`, and audits all
7 Rule-4-excluded pointer-only `bytes::Bytes` custom vtables (280 B, 35 slots, 0
non-relocation bytes) in `records.json["pointer_only_records"]`.

Usage:
  python3 -B verify.py --check               verify committed data.bin + records.json + shard
  python3 -B verify.py --self-test           --check plus 9 fail-closed negative controls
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
SHARD_REL = "research/data-windows/data-closure-w5c-115.json"
RECORDS_REL = "research/work-items/RE-002-i11363-data-closure-w5c-115/records.json"
DATA_BIN_REL = "research/work-items/RE-002-i11363-data-closure-w5c-115/data.bin"
R_X86_64_RELATIVE = 8
SOURCE_KIND = (
    "rustc 1.95.0 compiled object from committed clean-room Wave 5c evm data probes "
    "(src.rs + 7 loc_*.rs, dual clean offline builds); jump-table block offsets verified "
    "against node #115; .data.rel.ro/.data slots zeroed with .rela.dyn R_X86_64_RELATIVE audit"
)
BOUNDARY_BASIS = (
    "Complete compiled input section placed by RIP-relative relocation of an "
    "evm binary-inventory function (or pointer reached from one)"
)

RUSTC_FLAGS = [
    "--target=x86_64-unknown-linux-gnu",
    "--edition=2021",
    "-Copt-level=3",
    "-Coverflow-checks=on",
    "-Csymbol-mangling-version=v0",
    "-Cdebuginfo=0",
    "--crate-type=lib",
    "--emit=obj",
]

LOC_PROBES = [
    ('loc_hyper_evm', 'loc_hyper_evm.rs', 'hyper_evm.rs', 'l1/src/evm'),
    ('loc_token', 'loc_token.rs', 'token.rs', '/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-sol-types/src/abi'),
    ('loc_encoder', 'loc_encoder.rs', 'encoder.rs', '/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-sol-types/src/abi'),
    ('loc_utils', 'loc_utils.rs', 'utils.rs', '/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-sol-types/src'),
    ('loc_env', 'loc_env.rs', 'env.rs', '/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-evm/src/eth'),
    ('loc_revm_state', 'loc_revm_state.rs', 'lib.rs', '/home/ubuntu/hl/code_Mainnet/z_vendor/revm-state/src'),
    ('loc_revm_local', 'loc_revm_local.rs', 'local.rs', '/home/ubuntu/hl/code_Mainnet/z_vendor/revm-context/src'),
]

SHARD_SPECS = [
    (0x432efb, 64, '.rodata', 'rodata_loc', '0x547e630',
     "panic Location filename '.../revm-context/src/local.rs' reached via 0x64bf0e0 (0x432efb)",
     dict(loc_key='loc_revm_local', needle=b'/home/ubuntu/hl/code_Mainnet/z_vendor/revm-context/src/local.rs\x00', pointer_reached=True)),
    (0x435b5a, 73, '.rodata', 'rodata_loc', '0x38e23a0',
     "panic Location filename '.../alloy-sol-types/src/abi/encoder.rs' reached via 0x646e218/230/260 (0x435b5a)",
     dict(loc_key='loc_encoder', needle=b'/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-sol-types/src/abi/encoder.rs\x00', pointer_reached=True)),
    (0x435c90, 63, '.rodata', 'rodata_loc', '0x433dc40',
     "panic Location filename '.../alloy-evm/src/eth/env.rs' reached via 0x648f510 (0x435c90)",
     dict(loc_key='loc_env', needle=b'/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-evm/src/eth/env.rs\x00', pointer_reached=True)),
    (0x43ad8a, 24, '.rodata', 'rodata_loc', '0x29a6b90',
     "panic Location filename 'l1/src/evm/hyper_evm.rs' reached via 0x6443ca8 (0x43ad8a)",
     dict(loc_key='loc_hyper_evm', needle=b'l1/src/evm/hyper_evm.rs\x00', pointer_reached=True)),
    (0x43e262, 67, '.rodata', 'rodata_loc', '0x38e23a0',
     "panic Location filename '.../alloy-sol-types/src/utils.rs' reached via 0x646e248 (0x43e262)",
     dict(loc_key='loc_utils', needle=b'/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-sol-types/src/utils.rs\x00', pointer_reached=True)),
    (0x442470, 71, '.rodata', 'rodata_loc', '0x38e93e0',
     "panic Location filename '.../alloy-sol-types/src/abi/token.rs' reached via 0x646e200 (0x442470)",
     dict(loc_key='loc_token', needle=b'/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-sol-types/src/abi/token.rs\x00', pointer_reached=True)),
    (0x4513f0, 16, '.rodata', 'rodata_lit', '0x434d2c0',
     "byte-reversed 16-byte SIMD constant 'Wrapped HYPE' (0x4513f0)",
     dict(needle=b'\x00\x00\x00\x00EPYH depparW')),
    (0x452100, 16, '.rodata', 'rodata_lit', '0x38bf120',
     "16-byte SIMD prefix constant b'3333' + 12 zero bytes (0x452100)",
     dict(needle=b'3333\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00')),
    (0x4524f0, 16, '.rodata', 'rodata_lit', '0x434d2c0',
     "16-byte SIMD prefix constant b'UUUU' + 12 zero bytes (0x4524f0)",
     dict(needle=b'UUUU\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00')),
    (0x453180, 16, '.rodata', 'rodata_lit', '0x38bf120',
     "keccak256('RawAction(address,bytes)') upper 16 bytes (0x453180)",
     dict(needle=b'O\xe6\x0b\xed\xa4\x05\xf0\x04Ps\xb1\x85\xc7D\x12\xe3')),
    (0x456520, 16, '.rodata', 'rodata_lit', '0x38bf120',
     "keccak256('RawAction(address,bytes)') lower 16 bytes (0x456520)",
     dict(needle=b'\x8c\x7fX_\xb2\x95\xf7\xeb\x1ej\xeb\x8f\xbaa\xb2:')),
    (0x456540, 16, '.rodata', 'rodata_lit', '0x434d2c0',
     "byte-reversed 16-byte SIMD constant 'WHYPE' (0x456540)",
     dict(needle=b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00EPYHW')),
    (0x458200, 32, '.rodata', 'rodata_lit', '0x38bf120',
     "keccak256('RawAction(address,bytes)') full 32-byte digest covering 0x458207 (0x458200)",
     dict(needle=b'\x8c\x7fX_\xb2\x95\xf7\xeb\x1ej\xeb\x8f\xbaa\xb2:O\xe6\x0b\xed\xa4\x05\xf0\x04Ps\xb1\x85\xc7D\x12\xe3', covered_addresses=['0x458207'])),
    (0x45a0b4, 4, '.rodata', 'rodata_lit', '0x434d2c0',
     'u32 constant 24 (0x45a0b4)',
     dict(needle=b'\x18\x00\x00\x00')),
    (0x5ea790, 20, '.rodata', 'jump_table', '0x2334200',
     'LLVM 5-entry relative switch jump table for 0x2334200 (0x5ea790)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[64, 956, 508, 732, 284])),
    (0x5ead7f, 21, '.rodata', 'rodata_lit', '0x268d460',
     "string literal 'TransactionSignedWire' (0x5ead7f)",
     dict(needle=b'TransactionSignedWire')),
    (0x6009d4, 20, '.rodata', 'jump_table', '0x29a6b90',
     'LLVM 5-entry relative switch jump table for 0x29a6b90 (0x6009d4)',
     dict(classes=(0, 1, 2, 3, 2), block_offsets=[2092, 2084, 2064, 2074, 2064])),
    (0x6009e8, 20, '.rodata', 'jump_table', '0x29a6b90',
     'LLVM 5-entry relative switch jump table for 0x29a6b90 (0x6009e8)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[3968, 4076, 4022, 4049, 3995])),
    (0x6009fc, 20, '.rodata', 'jump_table', '0x29a6b90',
     'LLVM 5-entry relative switch jump table for 0x29a6b90 (0x6009fc)',
     dict(classes=(0, 1, 2, 3, 2), block_offsets=[5461, 5471, 5441, 5451, 5441])),
    (0x6018a2, 21, '.rodata', 'rodata_lit', '0x29a6b90',
     "string literal 'Uint conversion error' (0x6018a2)",
     dict(needle=b'Uint conversion error')),
    (0x602d58, 40, '.rodata', 'rodata_lit', '0x29a6b90',
     'usize[5] offset/size table [112, 104, 120, 136, 120] (0x602d58)',
     dict(needle=b'p\x00\x00\x00\x00\x00\x00\x00h\x00\x00\x00\x00\x00\x00\x00x\x00\x00\x00\x00\x00\x00\x00\x88\x00\x00\x00\x00\x00\x00\x00x\x00\x00\x00\x00\x00\x00\x00')),
    (0x79e340, 68, '.rodata', 'jump_table', '0x38bf120',
     'LLVM 17-entry relative switch jump table for 0x38bf120 (0x79e340)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16), block_offsets=[1043, 2344, 1897, 2956, 2984, 2079, 2487, 2551, 3222, 3072, 1466, 2216, 1573, 4611, 1349, 2637, 2837])),
    (0x79e384, 16, '.rodata', 'jump_table', '0x38bf120',
     'LLVM 4-entry relative switch jump table for 0x38bf120 (0x79e384)',
     dict(classes=(0, 1, 2, 3), block_offsets=[3771, 4581, 4542, 4562])),
    (0x79ebd7, 24, '.rodata', 'rodata_lit', '0x38e23a0',
     "string literal 'no current suffix offset' (0x79ebd7)",
     dict(needle=b'no current suffix offset')),
    (0x79ebef, 26, '.rodata', 'rodata_lit', '0x38bf120',
     "string literal 'topic list length mismatch' (0x79ebef)",
     dict(needle=b'topic list length mismatch')),
    (0x7a0b19, 24, '.rodata', 'rodata_lit', '0x38bf120',
     "Ethereum event signature 'RawAction(address,bytes)' (0x7a0b19)",
     dict(needle=b'RawAction(address,bytes)')),
    (0x7a1798, 24, '.rodata', 'rodata_lit', '0x38bf120',
     'u32[6] constant table [0, 1, 0, 3, 0, 4] (0x7a1798)',
     dict(needle=b'\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00')),
    (0x7c6190, 20, '.rodata', 'rodata_lit', '0x29a6b90',
     'EVM precompile address 0x0000...0814 covering 0x7c6190 & 0x7c61a0 (0x7c6190)',
     dict(needle=b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x08\x14', covered_addresses=['0x7c6190', '0x7c61a0'])),
    (0x7caac9, 20, '.rodata', 'rodata_lit', '0x434bda0',
     'EVM system contract address 0x2222...2222 (0x7caac9)',
     dict(needle=b'""""""""""""""""""""')),
    (0x7cab27, 20, '.rodata', 'rodata_lit', '0x434bda0',
     'EVM CoreWriter system address 0x3333...3333 (0x7cab27)',
     dict(needle=b'33333333333333333333')),
    (0x7cab3b, 20, '.rodata', 'rodata_lit', '0x434bda0',
     'EVM WHYPE9 system address 0x5555...5555 (0x7cab3b)',
     dict(needle=b'UUUUUUUUUUUUUUUUUUUU')),
    (0x7d0200, 20, '.rodata', 'jump_table', '0x44ef480',
     'LLVM 5-entry relative switch jump table for 0x44ef480 (0x7d0200)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[58, 578, 318, 448, 188])),
    (0x7d3586, 21, '.rodata', 'rodata_lit', '0x38a1870',
     "string literal 'TransactionSignedWire' (0x7d3586)",
     dict(needle=b'TransactionSignedWire')),
    (0x928cea, 23, '.rodata', 'rodata_lit', '0x547e630',
     "string literal 'transaction id overflow' (0x928cea)",
     dict(needle=b'transaction id overflow')),
    (0x929a33, 17, '.rodata', 'rodata_lit', '0x547e630',
     "string literal 'utils::abi_decode' (0x929a33)",
     dict(needle=b'utils::abi_decode')),
    (0x93e278, 20, '.rodata', 'jump_table', '0x5b69bb0',
     'LLVM 5-entry relative switch jump table for 0x5b69bb0 (0x93e278)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[70, 524, 310, 417, 203])),
    (0x93e28c, 20, '.rodata', 'jump_table', '0x5b6c070',
     'LLVM 5-entry relative switch jump table for 0x5b6c070 (0x93e28c)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[71, 399, 237, 320, 154])),
    (0x642d2f0, 32, '.data.rel.ro', 'relro_sig_tx', '0x268d460',
     "[&'static str; 2] = ['signature', 'transaction'] (0x642d2f0)",
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 6204820}, {'offset': 16, 'width': 8, 'kind': 8, 'addend': 6204829}])),
    (0x6443ca8, 24, '.data.rel.ro', 'relro_loc', '0x29a6b90',
     'core::panic::Location l1/src/evm/hyper_evm.rs:182:62 (0x6443ca8)',
     dict(loc_key='loc_hyper_evm', llc=(23, 182, 62), relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4435338}])),
    (0x6443e18, 32, '.data.rel.ro', 'relro_vtable_s24', '0x29a6b90',
     'dyn Trait 1-method vtable (drop=None, size=24, align=8, m0=0x2a02a00) (0x6443e18)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 44050944}])),
    (0x646e200, 24, '.data.rel.ro', 'relro_loc', '0x38e93e0',
     'core::panic::Location .../alloy-sol-types/src/abi/token.rs:90:9 (0x646e200)',
     dict(loc_key='loc_token', llc=(70, 90, 9), relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4465776}])),
    (0x646e218, 24, '.data.rel.ro', 'relro_loc', '0x38e23a0',
     'core::panic::Location .../alloy-sol-types/src/abi/encoder.rs:104:22 (0x646e218)',
     dict(loc_key='loc_encoder', llc=(72, 104, 22), relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4414298}])),
    (0x646e230, 24, '.data.rel.ro', 'relro_loc', '0x38e1760',
     'core::panic::Location .../alloy-sol-types/src/abi/encoder.rs:104:13 (0x646e230)',
     dict(loc_key='loc_encoder', llc=(72, 104, 13), relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4414298}])),
    (0x646e248, 24, '.data.rel.ro', 'relro_loc', '0x38e23a0',
     'core::panic::Location .../alloy-sol-types/src/utils.rs:28:5 (0x646e248)',
     dict(loc_key='loc_utils', llc=(66, 28, 5), relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4448866}])),
    (0x646e260, 24, '.data.rel.ro', 'relro_loc', '0x38e23a0',
     'core::panic::Location .../alloy-sol-types/src/abi/encoder.rs:85:44 (0x646e260)',
     dict(loc_key='loc_encoder', llc=(72, 85, 44), relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4414298}])),
    (0x648d9b8, 32, '.data.rel.ro', 'relro_sig_tx', '0x38a1870',
     "[&'static str; 2] = ['signature', 'transaction'] (0x648d9b8)",
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 8197115}, {'offset': 16, 'width': 8, 'kind': 8, 'addend': 8205723}])),
    (0x648f510, 24, '.data.rel.ro', 'relro_loc', '0x433dc40',
     'core::panic::Location .../alloy-evm/src/eth/env.rs:136:21 (0x648f510)',
     dict(loc_key='loc_env', llc=(62, 136, 21), relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4414608}])),
    (0x64a88e0, 24, '.data.rel.ro', 'relro_loc', '0x547e630',
     'core::panic::Location .../revm-state/src/lib.rs:60:21 (0x64a88e0)',
     dict(loc_key='loc_revm_state', llc=(59, 60, 21), relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4500453}])),
    (0x64a9948, 32, '.data.rel.ro', 'relro_empty_table', '0x547e630',
     'hashbrown empty RawTable (ctrl -> 0x450150 EMPTY_GROUP + 24 zero bytes; covers 0x64a9948 & 0x64a9958)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4522320}], covered_addresses=['0x64a9948', '0x64a9958'])),
    (0x64bf0e0, 24, '.data.rel.ro', 'relro_loc', '0x547e630',
     'core::panic::Location .../revm-context/src/local.rs:27:44 (0x64bf0e0)',
     dict(loc_key='loc_revm_local', llc=(63, 27, 44), relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4402939}])),
    (0x64fd8f8, 32, '.data', 'data_bytes_slot', '0x434bda0',
     'static Bytes header (len=544, vtable->0x646e188, ptr->0x7a08f9) (0x64fd8f8)',
     dict(slot_len=544, relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 105308552}, {'offset': 8, 'width': 8, 'kind': 8, 'addend': 7997689}])),
    (0x64fd918, 32, '.data', 'data_bytes_slot', '0x434bda0',
     'static Bytes header (len=122, vtable->0x646e188, ptr->0x7a0b31) (0x64fd918)',
     dict(slot_len=122, relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 105308552}, {'offset': 8, 'width': 8, 'kind': 8, 'addend': 7998257}])),
    (0x64fd938, 32, '.data', 'data_bytes_slot', '0x434bda0',
     'static Bytes header (len=2041, vtable->0x646e188, ptr->0x7a0be5) (0x64fd938)',
     dict(slot_len=2041, relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 105308552}, {'offset': 8, 'width': 8, 'kind': 8, 'addend': 7998437}])),
]

POINTER_ONLY_SPECS = [
    (0x6403fc0, 40, '0x38bf120', ['0x161bd20', '0x161be20', '0x161bd80', '0x161beb0', '0x161bce0'],
     'bytes::Bytes 5-fn-pointer custom vtable for 0x38bf120 (0x6403fc0)'),
    (0x6404008, 40, '0x38e1760', ['0x161bcf0', '0x161bd60', '0x161bd40', '0x161bea0', '0x161bc50'],
     'bytes::Bytes 5-fn-pointer custom vtable for 0x38e1760 (0x6404008)'),
    (0x64040c0, 40, '0x38bf120', ['0x161c5d0', '0x161c7b0', '0x161c670', '0x161c5b0', '0x161c3f0'],
     'bytes::Bytes 5-fn-pointer custom vtable for 0x38bf120 (0x64040c0)'),
    (0x64040e8, 40, '0x38bf120', ['0x161c620', '0x161c960', '0x161c820', '0x161c5b0', '0x161c4c0'],
     'bytes::Bytes 5-fn-pointer custom vtable for 0x38bf120 (0x64040e8)'),
    (0x6441d98, 40, '0x29a6b90', ['0x29f8750', '0x161be20', '0x161bd80', '0x29f8770', '0x29f8740'],
     'bytes::Bytes 5-fn-pointer custom vtable for 0x29a6b90 (0x6441d98)'),
    (0x6485430, 40, '0x433dc40', ['0x43bdfd0', '0x161be20', '0x161bd80', '0x43bdff0', '0x43bdfc0'],
     'bytes::Bytes 5-fn-pointer custom vtable for 0x433dc40 (0x6485430)'),
    (0x64bf1c0, 40, '0x547e630', ['0x5bdffa0', '0x161be20', '0x161bd80', '0x5bdffc0', '0x5bdff90'],
     'bytes::Bytes 5-fn-pointer custom vtable for 0x547e630 (0x64bf1c0)'),
]

# Audited target vtable referenced by the 3 .data static Bytes headers (0x64fd8f8/918/938)
STATIC_BYTES_VTABLE_VA = 0x646E188
STATIC_BYTES_VTABLE_TARGETS = [0x3913E90, 0x161BE20, 0x161BD80, 0x3913EB0, 0x3913E80]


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
    return raw, secs, rela_dyn


def load_code_starts(root: Path) -> set:
    bw = json.loads((root / "research/byte-windows.json").read_text(encoding="utf-8"))
    starts = set()
    for w in bw.get("windows", []):
        if w.get("target") in (None, "node115") and "start" in w:
            starts.add(int(w["start"]))
    for sp in bw.get("shards", []):
        sd = read_repo_json(root, sp)
        for w in sd.get("windows", []):
            if w.get("target") in (None, "node115") and "start" in w:
                starts.add(int(w["start"]))
    return starts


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
    """Compile src.rs + all 7 loc_*.rs cleanly in an isolated offline temp dir."""
    out = {}
    with tempfile.TemporaryDirectory(prefix=f"w5c_data_{label}_") as td:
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
            [rustc, *RUSTC_FLAGS, "--crate-name=data_closure_w5c", str(HERE / "src.rs"), "-o", str(src_o)],
            cwd=td_p, env=env, capture_output=True, text=True,
        )
        check(r.returncode == 0, f"rustc src.rs ({label}) failed: {r.stderr[-1000:]}")
        out["src"] = src_o.read_bytes()

        for key, fname, mapped_name, prefix in LOC_PROBES:
            sub = td_p / f"dir_{key}"
            sub.mkdir()
            rs_p = sub / mapped_name
            rs_p.write_bytes((HERE / fname).read_bytes())
            o_p = td_p / f"{key}.o"
            r = subprocess.run(
                [
                    rustc, *RUSTC_FLAGS,
                    f"--remap-path-prefix={sub}={prefix}",
                    f"--crate-name={key}", str(rs_p), "-o", str(o_p),
                ],
                cwd=td_p, env=env, capture_output=True, text=True,
            )
            check(r.returncode == 0, f"rustc {fname} ({label}) failed: {r.stderr[-1000:]}")
            out[key] = o_p.read_bytes()

        check(not (cargo_home / "registry").exists(), f"offline build ({label}) touched cargo registry")
    return out


def rebuild_objects(root: Path = ROOT):
    raw, secs, rela_dyn = parse_node(root)
    rustc = find_rustc()
    ver = subprocess.check_output([rustc, "--version"], text=True).strip()
    check("1.95.0" in ver, f"expected rustc 1.95.0, got {ver}")

    # Dual clean offline builds -> prove bit-for-bit determinism across all 8 compiled objects.
    objs_a = compile_suite(rustc, "passA")
    objs_b = compile_suite(rustc, "passB")
    check(objs_a == objs_b, "non-deterministic rustc 1.95.0 build: pass A != pass B")
    obj_shas = {k: sha256_bytes(v) for k, v in sorted(objs_a.items())}

    obj_src = ElfObj(objs_a["src"])
    loc_objs = {k: ElfObj(objs_a[k]) for k, *_ in LOC_PROBES}

    src_ro = [(nm, obj_src.sec_bytes(i), obj_src.relas_for(i)) for i, nm in enumerate(obj_src.names) if nm.startswith(".rodata")]
    src_relro = [(nm, obj_src.sec_bytes(i), obj_src.relas_for(i)) for i, nm in enumerate(obj_src.names) if nm.startswith(".data.rel.ro")]
    src_data = [(nm, obj_src.sec_bytes(i), obj_src.relas_for(i)) for i, nm in enumerate(obj_src.names) if nm.startswith(".data.") and not nm.startswith(".data.rel.ro")]

    compiled_jt_classes = {}
    for nm, sb, rels in src_ro:
        if len(sb) > 0 and len(sb) % 4 == 0 and len(rels) == len(sb) // 4:
            keys = [(sym, ra - ro) for ro, sym, _rt, ra in sorted(rels)]
            uniq = {}
            cls = tuple(uniq.setdefault(k, len(uniq)) for k in keys)
            compiled_jt_classes[cls] = nm

    relro_index = {}
    for nm, sb, rels in src_relro:
        offs = tuple(sorted(r[0] for r in rels))
        relro_index.setdefault((len(sb), offs, sb), nm)

    data_index = {}
    for nm, sb, rels in src_data:
        offs = tuple(sorted(r[0] for r in rels))
        data_index.setdefault((len(sb), offs, sb), nm)

    # Verify required compiled shapes in src.o
    sig_tx_want = struct.pack("<QQQQ", 0, 9, 0, 11)
    sig_tx_sec = relro_index.get((32, (0, 16), sig_tx_want))
    check(sig_tx_sec is not None, "src.o missing 32-byte ['signature','transaction'] .data.rel.ro")

    empty_tbl_want = b"\x00" * 32
    empty_tbl_sec = relro_index.get((32, (0,), empty_tbl_want))
    check(empty_tbl_sec is not None, "src.o missing 32-byte EMPTY_RAW_TABLE .data.rel.ro")

    vt_s24_want = struct.pack("<QQQQ", 0, 24, 8, 0)
    vt_s24_sec = relro_index.get((32, (24,), vt_s24_want))
    check(vt_s24_sec is not None, "src.o missing 32-byte vtable(drop=None, size=24, align=8)")

    bytes_vt_sec = relro_index.get((40, (0, 8, 16, 24, 32), b"\x00" * 40))
    check(bytes_vt_sec is not None, "src.o missing 40-byte BytesVtableShape .data.rel.ro")

    def find_loc(key: str, want_llc: tuple):
        o = loc_objs[key]
        for i, nm in enumerate(o.names):
            if nm.startswith(".data.rel.ro") and o.sh[i][5] == 24:
                sb = o.sec_bytes(i)
                rels = o.relas_for(i)
                if len(rels) == 1 and rels[0][0] == 0 and struct.unpack_from("<QII", sb, 8) == want_llc:
                    return sb, nm
        return None, None

    data_bin = bytearray()
    records = []
    shard_windows = []

    for idx, (va, size, sec_nm, kind, ref_fn, label, extra) in enumerate(SHARD_SPECS):
        rec_id = f"node115-w5c-data-evm-{va:x}"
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
            check(hit_sec is not None, f"src.o .rodata missing {va:#x}: {needle!r}")
            comp = needle
            compiled_sec = hit_sec
            if "covered_addresses" in extra:
                rec_extra["covered_addresses"] = extra["covered_addresses"]
        elif kind == "rodata_loc":
            needle = extra["needle"]
            lkey = extra["loc_key"]
            lo = loc_objs[lkey]
            hit_sec = next((nm for i, nm in enumerate(lo.names) if nm.startswith(".rodata") and needle in lo.sec_bytes(i)), None)
            check(hit_sec is not None, f"{lkey}.o .rodata missing {va:#x}: {needle!r}")
            comp = needle
            compiled_sec = hit_sec
            src_file = f"{lkey}.rs"
            if extra.get("pointer_reached"):
                rec_extra["pointer_reached"] = True
        elif kind == "jump_table":
            cls = extra["classes"]
            check(cls in compiled_jt_classes, f"src.o missing jump table class {cls} for {va:#x}")
            fn_va = int(ref_fn, 0)
            bos = extra["block_offsets"]
            check(len(bos) * 4 == size, f"jt size mismatch for {va:#x}")
            comp = b"".join(struct.pack("<i", fn_va + bo - va) for bo in bos)
            compiled_sec = compiled_jt_classes[cls]
            rec_extra["jump_table_classes"] = list(cls)
            rec_extra["jump_table_block_offsets"] = bos
        elif kind == "relro_sig_tx":
            comp = sig_tx_want
            compiled_sec = sig_tx_sec
            relocs = extra["relocs"]
        elif kind == "relro_empty_table":
            comp = empty_tbl_want
            compiled_sec = empty_tbl_sec
            relocs = extra["relocs"]
            if "covered_addresses" in extra:
                rec_extra["covered_addresses"] = extra["covered_addresses"]
        elif kind == "relro_vtable_s24":
            comp = vt_s24_want
            compiled_sec = vt_s24_sec
            relocs = extra["relocs"]
        elif kind == "relro_loc":
            lkey = extra["loc_key"]
            comp, compiled_sec = find_loc(lkey, extra["llc"])
            check(comp is not None, f"{lkey}.o missing Location{extra['llc']} for {va:#x}")
            src_file = f"{lkey}.rs"
            relocs = extra["relocs"]
        elif kind == "data_bytes_slot":
            want_b = struct.pack("<QQQQ", 0, 0, extra["slot_len"], 0)
            nm = data_index.get((32, (0, 8), want_b))
            check(nm is not None, f"src.o missing .data StaticBytesDataSlot(len={extra['slot_len']}) for {va:#x}")
            comp = want_b
            compiled_sec = nm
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
            "component": "evm",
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
            "component": "evm",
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

    # Audit all 7 Rule-4 pointer-only bytes::Bytes vtables (excluded from shard)
    pointer_only_records = []
    for va, size, ref_fn, targets_hex, label in POINTER_ONLY_SPECS:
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
            "id": f"node115-w5c-ptronly-{va:x}",
            "components": ["evm"],
            "section": ".data.rel.ro",
            "address": va,
            "end": va + size,
            "size": size,
            "shape_kind": "bytes_vtable_5",
            "target_kind": "text",
            "label": label,
            "referencing_function": ref_fn,
            "source_file": "src.rs",
            "compiled_section": bytes_vt_sec,
            "target_body_sha256": sha256_bytes(tgt),
            "relocations": relocs,
            "exclusion_reason": (
                f"All {size} bytes ({len(relocs)} x 8 B slots) are covered by R_X86_64_RELATIVE "
                "relocations (0 non-relocation bytes); tools/byte_progress.py "
                "(`len(masks) < len(target)`) excludes pointer-only tables from "
                "research/data-windows/*.json."
            ),
        })

    by_sec = {}
    for r in records:
        s = r["section"]
        by_sec.setdefault(s, {"objects": 0, "bytes": 0})
        by_sec[s]["objects"] += 1
        by_sec[s]["bytes"] += r["size"]

    total_direct_refs = sum(
        len(r.get("covered_addresses", [r["address"]]))
        for r in records
        if not r.get("pointer_reached")
    )
    total_ptr_reached = sum(1 for r in records if r.get("pointer_reached"))
    shard_reloc_slots = sum(len(r["relocations"] or []) for r in records)

    records_doc = {
        "schema_version": 1,
        "target": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "component": "evm",
        "rustc": ver,
        "rustc_flags": RUSTC_FLAGS,
        "dual_clean_build_obj_sha256": obj_shas,
        "total_objects": len(records),
        "total_bytes": len(data_bin),
        "total_direct_refs": total_direct_refs,
        "total_pointer_reached": total_ptr_reached,
        "shard_reloc_slots": shard_reloc_slots,
        "by_section": by_sec,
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
        f"covered_direct_refs: {total_direct_refs}",
        f"pointer_reached_objects: {total_ptr_reached}",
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
        if va < s:
            hi = mid - 1
        elif va >= e:
            lo = mid + 1
        else:
            return True
    return False


def build_verify_ctx(root: Path = ROOT) -> dict:
    raw, secs, rela_dyn = parse_node(root)
    code_starts = load_code_starts(root)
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
        code_starts=code_starts, dw=dw, other_spans=merge_spans(other_spans),
    )


def verify_all(
    root: Path = ROOT,
    *,
    ctx=None,
    flip_idx=None,
    bad_addend_idx=None,
    drop_reloc_idx=None,
    bad_jt_idx=None,
    bad_ptronly_idx=None,
    inject_ptronly_in_shard=False,
    inject_overlap_va=None,
):
    if ctx is None:
        ctx = build_verify_ctx(root)
    raw, secs, rela_dyn = ctx["raw"], ctx["secs"], ctx["rela_dyn"]
    code_starts = ctx["code_starts"]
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
    ro_s_info = secs[".rodata"]

    # Audit the shared 40-byte bytes::Bytes vtable (0x646e188) referenced by the 3 .data headers
    for slot_i, tva in enumerate(STATIC_BYTES_VTABLE_TARGETS):
        check(
            rela_dyn.get(STATIC_BYTES_VTABLE_VA + slot_i * 8) == (R_X86_64_RELATIVE, tva),
            f"0x646e188 vtable slot {slot_i} mismatch",
        )
        check(tva in code_starts, f"0x646e188 vtable target {tva:#x} not registered")

    if inject_ptronly_in_shard:
        pr0 = ptr_recs[0]
        bad_rec = dict(pr0, data_offset=0, source_body_sha256=pr0["target_body_sha256"])
        bad_win = {
            "id": pr0["id"],
            "target": "node115",
            "component": "evm",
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
            flip_pos = 16 if sec_nm == ".data" else (8 if sec_nm == ".data.rel.ro" else (sz - 1))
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
                if sec_nm == ".data":
                    # .data Bytes headers point to audited vtable 0x646e188 (+0) and embedded EVM bytecode in .rodata (+8)
                    if ro_off == 0:
                        check(ra == STATIC_BYTES_VTABLE_VA, f"unexpected .data vtable target {ra:#x}")
                    else:
                        check(ro_s_info["address"] <= ra < ro_s_info["address"] + ro_s_info["size"],
                              f".data bytecode target {ra:#x} outside .rodata")
                elif text_s["address"] <= ra < text_s["address"] + text_s["size"]:
                    check(ra in code_starts, f".text vtable target {ra:#x} at {va:#x} not registered")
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
        new_spans.append((va, va + sz))

    # Audit all 7 Rule-4 pointer-only bytes::Bytes vtables (excluded from shard)
    shard_addrs = {int(w["address"]) for w in wins}
    ptronly_slots = 0
    for pidx, pr in enumerate(ptr_recs):
        va, sz, sec_nm = int(pr["address"]), int(pr["size"]), pr["section"]
        check(sec_nm == ".data.rel.ro" and sz == 40, f"bad pointer-only record {va:#x}")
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
            check(
                r["addend"] in code_starts,
                f"pointer-only .text target {r['addend']:#x} at {va:#x} not registered in byte-windows",
            )
            ptronly_slots += 1
        new_spans.append((va, va + sz))

    if SHARD_REL in dw.get("shards", []):
        check(
            dw["evidence_sha256"].get(SHARD_REL) == sha256_bytes((root / SHARD_REL).read_bytes()),
            "shard sha256 mismatch in research/data-windows.json",
        )
        check(
            dw["evidence_sha256"].get(DATA_BIN_REL) == sha256_bytes(data_bin),
            "data.bin sha256 mismatch in research/data-windows.json",
        )
        check(
            dw["evidence_sha256"].get(RECORDS_REL) == sha256_bytes((HERE / "records.json").read_bytes()),
            "records.json sha256 mismatch in research/data-windows.json",
        )

    new_spans.sort()
    for i in range(1, len(new_spans)):
        check(new_spans[i][0] >= new_spans[i - 1][1],
              f"internal overlap {new_spans[i - 1]} vs {new_spans[i]}")
    j = 0
    for ns, ne in new_spans:
        while j < len(other_spans) and other_spans[j][1] <= ns:
            j += 1
        if j < len(other_spans) and other_spans[j][0] < ne:
            os_, oe = other_spans[j]
            raise ValueError(
                f"FAIL: overlap with existing data window [{ns:#x},{ne:#x}) vs [{os_:#x},{oe:#x})"
            )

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
    str_i = next(
        i for i, r in enumerate(recs)
        if r["section"] == ".rodata" and "jump_table_block_offsets" not in r
    )
    jt_i = next(i for i, r in enumerate(recs) if "jump_table_block_offsets" in r)
    rel_i = next(i for i, r in enumerate(recs) if r["section"] == ".data.rel.ro")
    dat_i = next(i for i, r in enumerate(recs) if r["section"] == ".data")
    existing_va = ctx["other_spans"][0][0]

    controls = [
        ("flip_rodata_literal", dict(flip_idx=str_i)),
        ("flip_rodata_jump_table", dict(flip_idx=jt_i)),
        ("flip_relro_non_reloc_byte", dict(flip_idx=rel_i)),
        ("flip_data_non_reloc_byte", dict(flip_idx=dat_i)),
        ("bad_rela_dyn_addend", dict(bad_addend_idx=rel_i)),
        ("drop_relro_reloc", dict(drop_reloc_idx=dat_i)),
        ("bad_jump_table_offset", dict(bad_jt_idx=jt_i)),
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
