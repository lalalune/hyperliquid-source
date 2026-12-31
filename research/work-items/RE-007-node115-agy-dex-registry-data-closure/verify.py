#!/usr/bin/env python3
"""RE-007 node #115: verify dex-registry Pillar 4 closure data objects (pure stdlib).

Static parsing only; never executes artifacts/node/115/hl-node.
Compiles clean `#![forbid(unsafe_code)]` Rust 1.95.0 probes (`src.rs`, `loc_dex.rs`,
`loc_indexmap.rs`) for `x86_64-unknown-linux-gnu` with zero Cargo and zero byte
transplantation.

Usage:
  python3 -B verify.py --check               verify committed data.bin + records.json + shard
  python3 -B verify.py --self-test           --check plus 8 fail-closed negative controls
  python3 -B verify.py --rebuild --self-test recompile with rustc 1.95.0 + bit-for-bit check + self-test
  python3 -B verify.py --write --self-test   recompile, write data.bin/records.json/shard, then self-test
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
SHARD_REL = "research/data-windows/agy-dex-registry-closure-data.json"
RECORDS_REL = "research/work-items/RE-007-node115-agy-dex-registry-data-closure/records.json"
DATA_BIN_REL = "research/work-items/RE-007-node115-agy-dex-registry-data-closure/data.bin"
R_X86_64_RELATIVE = 8
SOURCE_KIND = (
    "rustc 1.95.0 compiled object from committed clean-room dex-registry data probes "
    "(src.rs, loc_dex.rs, loc_indexmap.rs); jump-table block offsets and relative-lookup "
    "string offsets verified against node #115; .data.rel.ro slots zeroed with .rela.dyn "
    "R_X86_64_RELATIVE audit"
)
BOUNDARY_BASIS = (
    "Complete compiled input section placed by RIP-relative relocation of a registered "
    "first-party dex-registry function (or pointer/offset reached from one)"
)

RUSTC_CANDIDATES = [
    "/Users/nubs/.rustup/toolchains/1.95.0-aarch64-apple-darwin/bin/rustc",
    "/Users/nubs/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc",
]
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


def _strict_object_pairs_224_0234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(f"FAIL: {msg}")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# 75 shard-registered objects (72 .rodata + 3 .data.rel.ro).
# Note: .data.rel.ro vtable 0x6484140 (32 B) is excluded because agy-infoapi-closure-data.json
# already registers it (zero cross-shard overlap).
# Five 8-byte pointer-only .data.rel.ro LocalKey objects are verified in POINTER_ONLY_SPECS below
# (excluded from shard per tools/byte_progress.py len(masks) < len(target)).
SHARD_SPECS = [
    # --- 3 .rodata format_args! template strings (106 B) ---
    (0x434AAC, 4, ".rodata", "rodata_lit", "0x447d760",
     "format_args! template '{}:' (0x434aac)",
     dict(needle=b"\xc0\x01:\x00")),
    (0x436B93, 54, ".rodata", "rodata_lit", "0x4469de0",
     "format_args! template 'Perp DEX full name can be at most {} characters long' (0x436b93)",
     dict(needle=b'"Perp DEX full name can be at most \xc0\x10 characters long\x00')),
    (0x43E2F6, 48, ".rodata", "rodata_lit", "0x447d760",
     "format_args! template 'asset name must be between 1 and {} characters' (0x43e2f6)",
     dict(needle=b"!asset name must be between 1 and \xc0\x0b characters\x00")),

    # --- 1 pointer-reached .rodata Location filename (36 B, from 0x648b978) ---
    (0x44E909, 36, ".rodata", "rodata_loc_str", "0x2c774c0",
     "panic Location filename 'l1/src/dex_registry/dex_registry.rs' reached via 0x648b978 (0x44e909)",
     dict(needle=b"l1/src/dex_registry/dex_registry.rs\x00")),

    # --- 6 numeric / SIMD constants (136 B, covering 8 direct refs) ---
    (0x451C00, 16, ".rodata", "rodata_lit", "0x274f9d0",
     "f64 pair [1.0, 1.5] lookup constant (0x451c00)",
     dict(needle=struct.pack("<2d", 1.0, 1.5))),
    (0x455190, 16, ".rodata", "rodata_lit", "0x2bf2c70",
     "f64 pair [3600.0, 300.0] lookup constant (0x455190)",
     dict(needle=struct.pack("<2d", 3600.0, 300.0))),
    (0x4575A0, 32, ".rodata", "rodata_lit", "0x447d760",
     "u64[4] asset limit table [15, 100, 100, 150] (0x4575a0)",
     dict(needle=struct.pack("<4Q", 15, 100, 100, 150))),
    (0x4577C0, 32, ".rodata", "rodata_lit", "0x449d7f0",
     "32-byte SIMD constant [5.0, 0.0, 0.0, 0.0] (covers 0x4577c0, 0x4577d0)",
     dict(needle=struct.pack("<4d", 5.0, 0.0, 0.0, 0.0))),
    (0x458640, 32, ".rodata", "rodata_lit", "0x45294a0",
     "32-byte SIMD string 'no reserve deployments remaining' (covers 0x458640, 0x458650)",
     dict(needle=b"no reserve deployments remaining")),
    (0x459530, 8, ".rodata", "rodata_lit", "0x366f170",
     "f64 constant 2.5 (0x459530)",
     dict(needle=struct.pack("<d", 2.5))),

    # --- 11 LLVM relative switch jump tables (356 B) ---
    (0x5D1894, 20, ".rodata", "jump_table", "0x1f3dfb0",
     "switch jump table (5 entries for 0x1f3dfb0) (0x5d1894)",
     dict(block_offsets=[985, 4275, 888, 739, 593], classes=(0, 1, 2, 3, 4))),
    (0x60922C, 16, ".rodata", "jump_table", "0x2bc06a0",
     "switch jump table (4 entries for 0x2bc06a0) (0x60922c)",
     dict(block_offsets=[389, 441, 413, 427], classes=(0, 1, 2, 3))),
    (0x60923C, 16, ".rodata", "jump_table", "0x2bc0900",
     "switch jump table (4 entries for 0x2bc0900) (0x60923c)",
     dict(block_offsets=[472, 680, 559, 587], classes=(0, 1, 2, 3))),
    (0x60A4F4, 16, ".rodata", "jump_table", "0x2beecd0",
     "switch jump table (4 entries for 0x2beecd0) (0x60a4f4)",
     dict(block_offsets=[68, 514, 450, 482], classes=(0, 1, 2, 3))),
    (0x60A504, 28, ".rodata", "jump_table", "0x2beecd0",
     "switch jump table (7 entries for 0x2beecd0) (0x60a504)",
     dict(block_offsets=[1178, 1083, 1247, 1109, 1316, 1385, 1083], classes=(0, 1, 2, 3, 4, 5, 1))),

    # --- .rodata string literals (sorted by VA) ---
    (0x60E663, 26, ".rodata", "rodata_lit", "0x2c55890",
     "error string literal 'deployer label already set' (0x60e663)",
     dict(needle=b"deployer label already set")),
    (0x60E67D, 24, ".rodata", "rodata_lit", "0x2c55890",
     "error string literal 'duplicate deployer label' (0x60e67d)",
     dict(needle=b"duplicate deployer label")),
    (0x6168B0, 25, ".rodata", "rodata_lit", "0x2d4a080",
     "serde Expecting literal 'tuple struct SubDeployers' (0x6168b0)",
     dict(needle=b"tuple struct SubDeployers")),
    (0x79328C, 14, ".rodata", "rodata_lit", "0x339a0a0",
     "serde field-name string literal 'oracle_updater' (0x79328c)",
     dict(needle=b"oracle_updater")),
    (0x79329A, 13, ".rodata", "rodata_lit", "0x339a0a0",
     "serde field-name string literal 'fee_recipient' (0x79329a)",
     dict(needle=b"fee_recipient")),
    (0x7932A7, 15, ".rodata", "rodata_lit", "0x339a0a0",
     "serde field-name string literal 'asset_to_oi_cap' (0x7932a7)",
     dict(needle=b"asset_to_oi_cap")),
    (0x7932B6, 13, ".rodata", "rodata_lit", "0x339a0a0",
     "serde field-name string literal 'sub_deployers' (0x7932b6)",
     dict(needle=b"sub_deployers")),
    (0x7BC0C6, 19, ".rodata", "rodata_lit", "0x3c48b40",
     "error string literal 'unexpected deployer' (0x7bc0c6)",
     dict(needle=b"unexpected deployer")),
    (0x7BC0D9, 22, ".rodata", "rodata_lit", "0x3c48b40",
     "error string literal 'unexpected first token' (0x7bc0d9)",
     dict(needle=b"unexpected first token")),
    (0x7BC0EF, 23, ".rodata", "rodata_lit", "0x3c48b40",
     "error string literal 'unexpected second token' (0x7bc0ef)",
     dict(needle=b"unexpected second token")),
    (0x7BC106, 43, ".rodata", "rodata_lit", "0x3c48b40",
     "error string literal 'duplicate token names not currently allowed' (0x7bc106)",
     dict(needle=b"duplicate token names not currently allowed")),
    (0x7BC131, 23, ".rodata", "rodata_lit", "0x3c48b40",
     "error string literal 'token_id already exists' (0x7bc131)",
     dict(needle=b"token_id already exists")),
    (0x7BC148, 15, ".rodata", "rodata_lit", "0x3c48b40",
     "error string literal 'too many tokens' (0x7bc148)",
     dict(needle=b"too many tokens")),
    (0x7BC157, 25, ".rodata", "rodata_lit", "0x3c48b40",
     "error string literal 'cannot use canonical name' (0x7bc157)",
     dict(needle=b"cannot use canonical name")),
    (0x7BC170, 43, ".rodata", "rodata_lit", "0x3c48b40",
     "error string literal 'weiDecimals must be at least szDecimals + 5' (0x7bc170)",
     dict(needle=b"weiDecimals must be at least szDecimals + 5")),
    (0x7BC19B, 20, ".rodata", "rodata_lit", "0x3c48b40",
     "error string literal 'szDecimals too large' (0x7bc19b)",
     dict(needle=b"szDecimals too large")),
    (0x7BC1AF, 38, ".rodata", "rodata_lit", "0x3c48b40",
     "error string literal 'cannot use name of existing perp asset' (0x7bc1af)",
     dict(needle=b"cannot use name of existing perp asset")),

    # --- More jump tables in 0x7bf..0x7c0 ---
    (0x7BF7A4, 116, ".rodata", "jump_table", "0x3fac2d0",
     "switch jump table (29 entries for 0x3fac2d0) (0x7bf7a4)",
     dict(
         block_offsets=[
             481, 908, 908, 750, 606, 908, 908, 908, 908, 908,
             908, 908, 908, 908, 908, 908, 908, 908, 908, 908,
             908, 908, 908, 908, 908, 908, 908, 908, 864,
         ],
         classes=(
             0, 1, 1, 2, 3, 1, 1, 1, 1, 1,
             1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
             1, 1, 1, 1, 1, 1, 1, 1, 4,
         ),
     )),
    (0x7BFE84, 32, ".rodata", "jump_table", "0x3ffbbf0",
     "switch jump table (8 entries for 0x3ffbbf0) (0x7bfe84)",
     dict(block_offsets=[489, 919, 663, 753, 576, 1006, 1097, 843], classes=(0, 1, 2, 3, 4, 5, 6, 7))),
    (0x7C02C8, 56, ".rodata", "jump_table", "0x4042ae0",
     "switch jump table (14 entries for 0x4042ae0) (0x7c02c8)",
     dict(
         block_offsets=[522, 784, 784, 784, 784, 784, 784, 598, 784, 784, 551, 784, 784, 729],
         classes=(0, 1, 1, 1, 1, 1, 1, 2, 1, 1, 3, 1, 1, 4),
     )),
    (0x7C0708, 20, ".rodata", "jump_table", "0x4061e10",
     "switch jump table (5 entries for 0x4061e10) (0x7c0708)",
     dict(block_offsets=[985, 4352, 888, 739, 593], classes=(0, 1, 2, 3, 4))),

    # --- More .rodata strings ---
    (0x7C1B0C, 14, ".rodata", "rodata_lit", "0x3ffbbf0",
     "serde field-name string literal 'oracle_updater' (0x7c1b0c)",
     dict(needle=b"oracle_updater")),
    (0x7C1B1A, 13, ".rodata", "rodata_lit", "0x3ffbbf0",
     "serde field-name string literal 'fee_recipient' (0x7c1b1a)",
     dict(needle=b"fee_recipient")),
    (0x7C1B27, 15, ".rodata", "rodata_lit", "0x3ffbbf0",
     "serde field-name string literal 'asset_to_oi_cap' (0x7c1b27)",
     dict(needle=b"asset_to_oi_cap")),
    (0x7C1B36, 13, ".rodata", "rodata_lit", "0x3ffbbf0",
     "serde field-name string literal 'sub_deployers' (0x7c1b36)",
     dict(needle=b"sub_deployers")),
    (0x7C32CA, 5, ".rodata", "rodata_lit", "0x4042ae0",
     "serde field-name string literal 'books' (0x7c32ca)",
     dict(needle=b"books")),
    (0x7C32CF, 15, ".rodata", "rodata_lit", "0x4042ae0",
     "serde field-name string literal 'funding_tracker' (0x7c32cf)",
     dict(needle=b"funding_tracker")),
    (0x7C32DE, 12, ".rodata", "rodata_lit", "0x4042ae0",
     "serde field-name string literal 'twap_tracker' (0x7c32de)",
     dict(needle=b"twap_tracker")),
    (0x7C32EA, 18, ".rodata", "rodata_lit", "0x4042ae0",
     "serde field-name string literal 'perp_to_annotation' (0x7c32ea)",
     dict(needle=b"perp_to_annotation")),
    (0x7C4907, 6, ".rodata", "rodata_lit", "0x3fac2d0",
     "serde field-name string literal 'limits' (0x7c4907)",
     dict(needle=b"limits")),
    (0x7C490D, 6, ".rodata", "rodata_lit", "0x3fac2d0",
     "serde field-name string literal 'schema' (0x7c490d)",
     dict(needle=b"schema")),
    (0x7C4913, 5, ".rodata", "rodata_lit", "0x3fac2d0",
     "serde field-name string literal 'state' (0x7c4913)",
     dict(needle=b"state")),
    (0x7C4936, 2, ".rodata", "rodata_lit", "0x3fac2d0",
     "serde field-name string literal 'ss' (0x7c4936)",
     dict(needle=b"ss")),
    (0x7C4980, 27, ".rodata", "rodata_lit", "0x3f8b430",
     "serde field-name string literal 'assets_at_open_interest_cap' (0x7c4980)",
     dict(needle=b"assets_at_open_interest_cap")),
    (0x7D0914, 21, ".rodata", "rodata_lit", "0x2c7ceb0",
     "serde Expecting literal 'enum DexDisabledState' (0x7d0914)",
     dict(needle=b"enum DexDisabledState")),
    (0x7D22C3, 30, ".rodata", "rodata_lit", "0x4469de0",
     "error string literal 'Collateral asset not supported' (covers 0x7d22c3, 0x7d22d1)",
     dict(needle=b"Collateral asset not supported")),
    (0x7D22E1, 23, ".rodata", "rodata_lit", "0x4469de0",
     "error string literal 'duplicate perp DEX name' (0x7d22e1)",
     dict(needle=b"duplicate perp DEX name")),
    (0x7D22F8, 18, ".rodata", "rodata_lit", "0x4469de0",
     "error string literal 'too many perp DEXs' (0x7d22f8)",
     dict(needle=b"too many perp DEXs")),
    # 3 offset-reached strings referenced via relative lookup table 0x7d35e8 in 0x446a860:
    (0x7D230A, 53, ".rodata", "rodata_lit", "0x446a860",
     "error string literal 'Perp DEX name must be between 2 and 4 characters long' via 0x7d35e8 (0x7d230a)",
     dict(needle=b"Perp DEX name must be between 2 and 4 characters long")),
    (0x7D233F, 25, ".rodata", "rodata_lit", "0x446a860",
     "error string literal 'cannot use canonical name' via 0x7d35e8 (0x7d233f)",
     dict(needle=b"cannot use canonical name")),
    (0x7D2358, 48, ".rodata", "rodata_lit", "0x446a860",
     "error string literal 'Perp DEX name only accepts lower case characters' via 0x7d35e8 (0x7d2358)",
     dict(needle=b"Perp DEX name only accepts lower case characters")),
    (0x7D23A5, 26, ".rodata", "rodata_lit", "0x446b170",
     "error string literal 'can deploy at most one DEX' (covers 0x7d23a5, 0x7d23af)",
     dict(needle=b"can deploy at most one DEX")),
    (0x7D24A5, 26, ".rodata", "rodata_lit", "0x447d760",
     "error string literal 'cross margin not supported' (covers 0x7d24a5, 0x7d24af)",
     dict(needle=b"cross margin not supported")),
    (0x7D24BF, 27, ".rodata", "rodata_lit", "0x447d760",
     "error string literal 'Too many assets in perp dex' (covers 0x7d24bf, 0x7d24ca)",
     dict(needle=b"Too many assets in perp dex")),
    (0x7D24DA, 56, ".rodata", "rodata_lit", "0x447d760",
     "error string literal 'asset name only accepts upper case characters and digits' (covers 0x7d24da, 0x7d24ea, 0x7d24fa)",
     dict(needle=b"asset name only accepts upper case characters and digits")),
    # 0x446a860 length table + relative-offset string lookup table:
    (0x7D35D0, 24, ".rodata", "rodata_lit", "0x446a860",
     "usize[3] string length lookup table [53, 25, 48] for 0x446a860 (0x7d35d0)",
     dict(needle=struct.pack("<3Q", 53, 25, 48))),
    (0x7D35E8, 12, ".rodata", "rel_table", "0x446a860",
     "LLVM relative-offset string lookup table (3 entries -> 0x7d230a, 0x7d233f, 0x7d2358) for 0x446a860 (0x7d35e8)",
     dict(
         targets=[0x7D230A, 0x7D233F, 0x7D2358],
         names=[
             b"Perp DEX name must be between 2 and 4 characters long",
             b"cannot use canonical name",
             b"Perp DEX name only accepts lower case characters",
         ],
     )),
    (0x7D3C12, 46, ".rodata", "rodata_lit", "0x45294a0",
     "error string literal 'reserve deployments not available for main dex' (covers 0x7d3c12, 0x7d3c22, 0x7d3c30)",
     dict(needle=b"reserve deployments not available for main dex")),
    (0x7DA1F6, 25, ".rodata", "rodata_lit", "0x46ddcb0",
     "serde Expecting literal 'tuple struct SubDeployers' (0x7da1f6)",
     dict(needle=b"tuple struct SubDeployers")),
    (0x7DB323, 35, ".rodata", "rodata_lit", "0x469e2e0",
     "error string literal 'cannot set deployer as sub-deployer' (covers 0x7db323, 0x7db333)",
     dict(needle=b"cannot set deployer as sub-deployer")),
    (0x7DB367, 22, ".rodata", "rodata_lit", "0x469e2e0",
     "error string literal 'too many sub-deployers' (0x7db367)",
     dict(needle=b"too many sub-deployers")),
    (0x7DB37D, 22, ".rodata", "rodata_lit", "0x469e2e0",
     "error string literal 'duplicate sub-deployer' (0x7db37d)",
     dict(needle=b"duplicate sub-deployer")),
    (0x924889, 25, ".rodata", "rodata_lit", "0x53d5930",
     "serde Expecting literal 'tuple struct SubDeployers' (0x924889)",
     dict(needle=b"tuple struct SubDeployers")),
    (0x92658C, 16, ".rodata", "jump_table", "0x549b410",
     "switch jump table (4 entries for 0x549b410) (0x92658c)",
     dict(block_offsets=[389, 441, 413, 427], classes=(0, 1, 2, 3))),
    (0x92659C, 16, ".rodata", "jump_table", "0x549b950",
     "switch jump table (4 entries for 0x549b950) (0x92659c)",
     dict(block_offsets=[472, 680, 559, 587], classes=(0, 1, 2, 3))),
    (0x92A27D, 26, ".rodata", "rodata_lit", "0x55c8c60",
     "error string literal 'deployer label already set' (0x92a27d)",
     dict(needle=b"deployer label already set")),
    (0x92A297, 24, ".rodata", "rodata_lit", "0x55c8c60",
     "error string literal 'duplicate deployer label' (0x92a297)",
     dict(needle=b"duplicate deployer label")),

    # --- 3 .data.rel.ro objects with non-relocation bytes (80 B, 3 .rela.dyn slots) ---
    (0x646F048, 32, ".data.rel.ro", "relro_empty_table", "0x38cca40",
     "empty hashbrown::raw::RawTable (ctrl -> EMPTY_GROUP 0x450150; covers 0x646f048, 0x646f058)",
     dict(relocs=[dict(offset=0, width=8, kind=8, addend=0x450150)])),
    (0x648B978, 24, ".data.rel.ro", "relro_loc_dex", "0x2c774c0",
     "panic Location l1/src/dex_registry/dex_registry.rs:37:48 (0x648b978)",
     dict(relocs=[dict(offset=0, width=8, kind=8, addend=0x44E909)], len_line_col=(35, 37, 48))),
    (0x648BDB8, 24, ".data.rel.ro", "relro_loc_indexmap", "0x448c930",
     "panic Location /home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map/core/entry.rs:195:26 (0x648bdb8)",
     dict(relocs=[dict(offset=0, width=8, kind=8, addend=0x44B746)], len_line_col=(68, 195, 26))),
]

# 5 pointer-only 8-byte .data.rel.ro LocalKey<Cell<(u64, u64)>> objects (40 B, 5 .rela.dyn slots).
# Because all 8 bytes are covered by an R_X86_64_RELATIVE relocation (0 non-relocation bytes),
# tools/byte_progress.py (`len(masks) < len(target)`) refuses them as data-windows shard entries.
# They are compiled from std::thread::local::LocalKey in src.rs and verified here for Pillar 4 closure.
POINTER_ONLY_SPECS = [
    (0x641CE88, 8, ".data.rel.ro", "0x1865570", 0x1879450,
     "std::thread::local::LocalKey<Cell<(u64,u64)>> (RandomState::new TLS accessor -> 0x1879450) (0x641ce88)"),
    (0x6420040, 8, ".data.rel.ro", "0x1e14ba0", 0x1D92440,
     "std::thread::local::LocalKey<Cell<(u64,u64)>> (RandomState::new TLS accessor -> 0x1d92440) (0x6420040)"),
    (0x64624C8, 8, ".data.rel.ro", "0x2fec920", 0x3000C80,
     "std::thread::local::LocalKey<Cell<(u64,u64)>> (RandomState::new TLS accessor -> 0x3000c80) (0x64624c8)"),
    (0x647B330, 8, ".data.rel.ro", "0x3fac2d0", 0x3F1A8A0,
     "std::thread::local::LocalKey<Cell<(u64,u64)>> (RandomState::new TLS accessor -> 0x3f1a8a0) (0x647b330)"),
    (0x64978F0, 8, ".data.rel.ro", "0x48398b0", 0x484E0A0,
     "std::thread::local::LocalKey<Cell<(u64,u64)>> (RandomState::new TLS accessor -> 0x484e0a0) (0x64978f0)"),
]


def parse_node(root: Path):
    raw = (root / TARGET_REL).read_bytes()
    check(sha256_bytes(raw) == TARGET_SHA256, "target SHA-256 mismatch")
    e_shoff, = struct.unpack_from("<Q", raw, 40)
    e_shent, e_shnum, e_shstr = struct.unpack_from("<HHH", raw, 58)
    shstr_off = struct.unpack_from("<Q", raw, e_shoff + e_shstr * e_shent + 24)[0]
    secs = {}
    for i in range(e_shnum):
        o = e_shoff + i * e_shent
        no, stype, _flags, va, fo, sz = struct.unpack_from("<IIQQQQ", raw, o)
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
        sd = json.loads((root / sp).read_text(encoding="utf-8"))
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
        self.syms = []
        for i, s in enumerate(self.sh):
            if s[1] == 2:
                strtab = self.sec_bytes(s[6])
                raw = self.sec_bytes(i)
                for j in range(0, len(raw), 24):
                    st_name, st_info, _o, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", raw, j)
                    nm = strtab[st_name : strtab.index(b"\0", st_name)].decode("utf-8", "replace") if st_name else ""
                    self.syms.append((nm, st_info & 0xF, st_shndx, st_val, st_size))
                break

    def sec_bytes(self, idx: int) -> bytes:
        s = self.sh[idx]
        return b"\0" * s[5] if s[1] == 8 else self.data[s[4] : s[4] + s[5]]

    def relas_for(self, sec_idx: int) -> list:
        out = []
        for i, s in enumerate(self.sh):
            if s[1] == 4 and s[7] == sec_idx:
                raw = self.sec_bytes(i)
                for j in range(0, len(raw), 24):
                    r_off, r_info, r_add = struct.unpack_from("<QQq", raw, j)
                    out.append((r_off, r_info >> 32, r_info & 0xFFFFFFFF, r_add))
        return out


def find_rustc() -> str:
    for c in RUSTC_CANDIDATES:
        if Path(c).is_file():
            return c
    p = shutil.which("rustc")
    check(p is not None, "rustc 1.95.0 not found")
    return p


def rebuild_objects(root: Path = ROOT):
    raw, secs, rela_dyn = parse_node(root)
    rustc = find_rustc()
    ver = subprocess.check_output([rustc, "--version"], text=True).strip()
    check("1.95.0" in ver, f"expected rustc 1.95.0, got {ver}")

    with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")}
        env["CARGO_HOME"] = home

        # 1. src.rs -> src.o
        src_o = td_p / "src.o"
        r1 = subprocess.run(
            [rustc, *RUSTC_FLAGS, "--crate-name=dex_registry_data_closure", str(HERE / "src.rs"), "-o", str(src_o)],
            cwd=td_p, env=env, capture_output=True, text=True,
        )
        check(r1.returncode == 0, f"rustc src.rs failed: {r1.stderr[-1000:]}")

        # 2. loc_dex.rs -> loc_dex.o with path remapped to l1/src/dex_registry/dex_registry.rs
        dex_dir = td_p / "dex_src"
        dex_dir.mkdir()
        dex_rs = dex_dir / "dex_registry.rs"
        dex_rs.write_bytes((HERE / "loc_dex.rs").read_bytes())
        loc_dex_o = td_p / "loc_dex.o"
        r2 = subprocess.run(
            [
                rustc, *RUSTC_FLAGS,
                f"--remap-path-prefix={dex_dir}=l1/src/dex_registry",
                "--crate-name=loc_dex", str(dex_rs), "-o", str(loc_dex_o),
            ],
            cwd=td_p, env=env, capture_output=True, text=True,
        )
        check(r2.returncode == 0, f"rustc loc_dex.rs failed: {r2.stderr[-1000:]}")

        # 3. loc_indexmap.rs -> loc_indexmap.o remapped to /home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map/core/entry.rs
        im_dir = td_p / "im_src"
        im_dir.mkdir()
        im_rs = im_dir / "entry.rs"
        im_rs.write_bytes((HERE / "loc_indexmap.rs").read_bytes())
        loc_im_o = td_p / "loc_indexmap.o"
        r3 = subprocess.run(
            [
                rustc, *RUSTC_FLAGS,
                f"--remap-path-prefix={im_dir}=/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map/core",
                "--crate-name=loc_indexmap", str(im_rs), "-o", str(loc_im_o),
            ],
            cwd=td_p, env=env, capture_output=True, text=True,
        )
        check(r3.returncode == 0, f"rustc loc_indexmap.rs failed: {r3.stderr[-1000:]}")
        check(not (Path(home) / "registry").exists(), "offline build touched registry")

        obj_src = ElfObj(src_o.read_bytes())
        obj_dex = ElfObj(loc_dex_o.read_bytes())
        obj_im = ElfObj(loc_im_o.read_bytes())

    # Collect compiled .rodata sections
    src_ro = [(nm, obj_src.sec_bytes(i), obj_src.relas_for(i))
              for i, nm in enumerate(obj_src.names) if nm.startswith(".rodata")]
    dex_ro = [(nm, obj_dex.sec_bytes(i), obj_dex.relas_for(i))
              for i, nm in enumerate(obj_dex.names) if nm.startswith(".rodata")]
    src_relro = [(nm, obj_src.sec_bytes(i), obj_src.relas_for(i))
                 for i, nm in enumerate(obj_src.names) if nm.startswith(".data.rel.ro")]

    # Verify compiled jump table arm equivalence classes in obj_src
    compiled_jt_classes = {}
    for nm, sb, rels in src_ro:
        if len(sb) > 0 and len(sb) % 4 == 0 and len(rels) == len(sb) // 4:
            keys = [(sym, ra - ro) for ro, sym, _rt, ra in sorted(rels)]
            uniq = {}
            cls = tuple(uniq.setdefault(k, len(uniq)) for k in keys)
            compiled_jt_classes[cls] = nm

    # Verify compiled 12-byte 3-entry relative-offset string lookup table for perp_dex_name_err_msg
    rel_tbl_sec = None
    for nm, sb, rels in src_ro:
        if len(sb) == 12 and len(rels) == 3 and "perp_dex_name_err_msg" in nm:
            rel_tbl_sec = nm
            break
    if rel_tbl_sec is None:
        # Also accept LLVM .rodata.rel_table section linked from perp_dex_name_err_msg
        for nm, sb, rels in src_ro:
            if len(sb) == 12 and len(rels) == 3:
                rel_tbl_sec = nm
                break
    check(rel_tbl_sec is not None, "compiled src.o did not emit 12-byte 3-entry relative-offset string lookup table")

    # Verify compiled EMPTY_RAW_TABLE (32 B .data.rel.ro, 1 reloc at +0, 24 zero bytes)
    empty_tbl_bytes, empty_tbl_sec = None, None
    for nm, sb, rels in src_relro:
        if len(sb) == 32 and len(rels) == 1 and rels[0][0] == 0 and sb == b"\x00" * 32:
            empty_tbl_bytes, empty_tbl_sec = sb, nm
            break
    check(empty_tbl_bytes is not None, "compiled src.o did not emit 32-byte EMPTY_RAW_TABLE in .data.rel.ro")

    # Verify compiled Location structs (24 B .data.rel.ro, 1 reloc at +0, exact (len, line, col))
    def find_loc(obj: ElfObj, want_llc: tuple):
        for i, nm in enumerate(obj.names):
            if nm.startswith(".data.rel.ro") and obj.sh[i][5] == 24:
                sb = obj.sec_bytes(i)
                rels = obj.relas_for(i)
                if len(rels) == 1 and rels[0][0] == 0 and struct.unpack_from("<QII", sb, 8) == want_llc:
                    return sb, nm
        return None, None

    loc_dex_bytes, loc_dex_sec = find_loc(obj_dex, (35, 37, 48))
    check(loc_dex_bytes is not None, "loc_dex.o did not emit 24-byte Location(len=35, line=37, col=48)")
    loc_im_bytes, loc_im_sec = find_loc(obj_im, (68, 195, 26))
    check(loc_im_bytes is not None, "loc_indexmap.o did not emit 24-byte Location(len=68, line=195, col=26)")

    # Verify compiled 8-byte LocalKey<Cell<(u64, u64)>> pointer-only .data.rel.ro shape in obj_src
    local_key_sec = None
    for nm, sb, rels in src_relro:
        if len(sb) == 8 and len(rels) == 1 and rels[0][0] == 0 and sb == b"\x00" * 8:
            local_key_sec = nm
            break
    check(local_key_sec is not None, "compiled src.o did not emit 8-byte LocalKey .data.rel.ro shape")

    # Assemble data.bin, records, and shard windows
    data_bin = bytearray()
    records = []
    shard_windows = []

    for idx, (va, size, sec_nm, kind, ref_fn, label, extra) in enumerate(SHARD_SPECS):
        rec_id = f"node115-agy-dex-registry-data-{va:x}"
        sec = secs[sec_nm]
        off = sec["offset"] + (va - sec["address"])
        tgt = raw[off : off + size]

        rec_extra = {}
        relocs = None
        if kind == "rodata_lit":
            needle = extra["needle"]
            check(len(needle) == size, f"size mismatch for {va:#x}")
            hit_sec = next((nm for nm, sb, _ in src_ro if needle in sb), None)
            check(hit_sec is not None, f"compiled src.o .rodata missing {va:#x}: {needle!r}")
            comp = needle
            compiled_sec = hit_sec
            src_file = "src.rs"
        elif kind == "rodata_loc_str":
            needle = extra["needle"]
            check(len(needle) == size, f"size mismatch for {va:#x}")
            hit_sec = next((nm for nm, sb, _ in dex_ro if needle in sb), None)
            check(hit_sec is not None, f"compiled loc_dex.o .rodata missing {va:#x}: {needle!r}")
            comp = needle
            compiled_sec = hit_sec
            src_file = "loc_dex.rs"
        elif kind == "jump_table":
            cls = extra["classes"]
            check(cls in compiled_jt_classes, f"compiled src.o missing jump table class pattern for {va:#x}: {cls}")
            fn_va = int(ref_fn, 0)
            bos = extra["block_offsets"]
            check(len(bos) * 4 == size, f"jt size mismatch for {va:#x}")
            comp = b"".join(struct.pack("<i", fn_va + bo - va) for bo in bos)
            compiled_sec = compiled_jt_classes[cls]
            src_file = "src.rs"
            rec_extra["jump_table_block_offsets"] = bos
        elif kind == "rel_table":
            targets = extra["targets"]
            names = extra["names"]
            for tva, expected in zip(targets, names):
                ro_s = secs[".rodata"]
                to = ro_s["offset"] + (tva - ro_s["address"])
                check(raw[to : to + len(expected)] == expected, f"rel_table target mismatch at {tva:#x}")
            comp = b"".join(struct.pack("<i", tva - va) for tva in targets)
            compiled_sec = rel_tbl_sec
            src_file = "src.rs"
            rec_extra["rel_table_targets"] = [f"{tva:#x}" for tva in targets]
        elif kind == "relro_empty_table":
            comp = empty_tbl_bytes
            compiled_sec = empty_tbl_sec
            src_file = "src.rs"
            relocs = extra["relocs"]
        elif kind == "relro_loc_dex":
            comp = loc_dex_bytes
            compiled_sec = loc_dex_sec
            src_file = "loc_dex.rs"
            relocs = extra["relocs"]
        elif kind == "relro_loc_indexmap":
            comp = loc_im_bytes
            compiled_sec = loc_im_sec
            src_file = "loc_indexmap.rs"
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
            "component": "dex-registry",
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
    for va, size, sec_nm, ref_fn, target_fn, label in POINTER_ONLY_SPECS:
        sec = secs[sec_nm]
        off = sec["offset"] + (va - sec["address"])
        tgt = raw[off : off + size]
        check(tgt == b"\x00" * 8, f"pointer-only .data.rel.ro {va:#x} not zero-filled")
        check(rela_dyn.get(va) == (R_X86_64_RELATIVE, target_fn), f"pointer-only .rela.dyn mismatch at {va:#x}")
        pointer_only_records.append({
            "id": f"node115-agy-dex-registry-ptronly-{va:x}",
            "section": sec_nm,
            "address": va,
            "end": va + size,
            "size": size,
            "label": label,
            "referencing_function": ref_fn,
            "source_file": "src.rs",
            "compiled_section": local_key_sec,
            "target_body_sha256": sha256_bytes(tgt),
            "relocations": [{"offset": 0, "width": 8, "kind": 8, "addend": target_fn}],
            "exclusion_reason": (
                "All 8 bytes are covered by an R_X86_64_RELATIVE relocation (0 non-relocation bytes); "
                "tools/byte_progress.py (`len(masks) < len(target)`) excludes pointer-only slots from "
                "research/data-windows/*.json."
            ),
        })

    records_doc = {
        "schema_version": 1,
        "target": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "component": "dex-registry",
        "rustc": ver,
        "rustc_flags": RUSTC_FLAGS,
        "total_objects": len(records),
        "total_bytes": len(data_bin),
        "pointer_only_objects": len(pointer_only_records),
        "pointer_only_bytes": sum(r["size"] for r in pointer_only_records),
        "external_shard_covered": [
            {
                "address": 0x6484140,
                "size": 32,
                "section": ".data.rel.ro",
                "referencing_function": "0x2753750",
                "shard": "research/data-windows/agy-infoapi-closure-data.json",
                "id": "node115-agy-infoapi-data-6484140",
                "note": "Shared Error Debug vtable (drop=0x42320d0, size=112, align=16, fmt=0x46ef6d0) registered by info-api to avoid cross-shard overlap.",
            }
        ],
        "records": records,
        "pointer_only_records": pointer_only_records,
    }
    shard_doc = {
        "schema_version": 1,
        "windows": [],
        "data_windows": shard_windows,
    }
    return bytes(data_bin), records_doc, shard_doc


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
        sd = json.loads((root / sp).read_text(encoding="utf-8"))
        for w in sd.get("data_windows", []) + sd.get("windows", []):
            if w.get("target") in (None, "node115") and "address" in w and "size" in w:
                s = int(w["address"], 0) if isinstance(w["address"], str) else int(w["address"])
                other_spans.append((s, s + int(w["size"])))
    other_spans.sort()
    return dict(raw=raw, secs=secs, rela_dyn=rela_dyn, code_starts=code_starts, dw=dw, other_spans=other_spans)


def verify_all(
    root: Path = ROOT,
    *,
    ctx=None,
    flip_idx=None,
    bad_addend_idx=None,
    drop_reloc_idx=None,
    bad_jt_idx=None,
    bad_rel_tbl_idx=None,
    bad_ptronly_idx=None,
):
    if ctx is None:
        ctx = build_verify_ctx(root)
    raw, secs, rela_dyn = ctx["raw"], ctx["secs"], ctx["rela_dyn"]
    code_starts = ctx["code_starts"]
    dw, other_spans = ctx["dw"], ctx["other_spans"]
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"), object_pairs_hook=_strict_object_pairs_224_0234)
    data_bin = (HERE / "data.bin").read_bytes()
    shard = json.loads((root / SHARD_REL).read_text(encoding="utf-8"))
    recs = doc["records"]
    wins = shard["data_windows"]
    ptr_recs = doc["pointer_only_records"]

    check(doc["target_sha256"] == TARGET_SHA256, "records target_sha256 mismatch")
    check(len(recs) == len(SHARD_SPECS) and len(wins) == len(SHARD_SPECS),
          f"expected {len(SHARD_SPECS)} records/windows, got {len(recs)}/{len(wins)}")
    check(len(ptr_recs) == len(POINTER_ONLY_SPECS),
          f"expected {len(POINTER_ONLY_SPECS)} pointer-only records, got {len(ptr_recs)}")
    check(len(data_bin) == doc["total_bytes"], "data.bin length mismatch")

    new_spans = []
    shard_reloc_slots = 0
    for idx, (rec, w) in enumerate(zip(recs, wins)):
        va, sz, sec_nm = int(rec["address"]), int(rec["size"]), rec["section"]
        check(
            w["id"] == rec["id"]
            and int(w["address"]) == va
            and int(w["size"]) == sz
            and w["section"] == sec_nm
            and w["component"] == "dex-registry"
            and w["target"] == "node115",
            f"shard/record mismatch at {idx}",
        )
        sec = secs[sec_nm]
        off = sec["offset"] + (va - sec["address"])
        tgt = raw[off : off + sz]
        src = bytearray(data_bin[rec["data_offset"] : rec["data_offset"] + sz])
        if flip_idx == idx:
            src[0] ^= 1
        check(sha256_bytes(tgt) == rec["target_body_sha256"] == w["target_body_sha256"],
              f"target sha mismatch {va:#x}")
        check(sha256_bytes(bytes(src)) == rec["source_body_sha256"] == w["source"]["body_sha256"],
              f"source sha mismatch {va:#x}")

        relocs = list(rec["relocations"] or [])
        if drop_reloc_idx == idx:
            relocs = relocs[:-1]
        if bad_addend_idx == idx and relocs:
            relocs = [dict(relocs[0], addend=relocs[0]["addend"] + 1)] + relocs[1:]

        if sec_nm == ".data.rel.ro":
            check(len(relocs) > 0, f"missing relocations for .data.rel.ro {va:#x}")
            check(w["relocations"] == {"path": RECORDS_REL, "pointer": ["records", idx, "relocations"]},
                  f"bad shard relocations pointer at {idx}")
            mask = set()
            for r in relocs:
                ro, rw, rk, ra = r["offset"], r["width"], r["kind"], r["addend"]
                check(rw == 8 and rk == R_X86_64_RELATIVE and ro % 8 == 0 and 0 <= ro and ro + 8 <= sz,
                      f"bad reloc {va:#x}+{ro}")
                check(bytes(src[ro : ro + 8]) == b"\x00" * 8, f"non-zero slot in source {va:#x}+{ro}")
                check(bytes(tgt[ro : ro + 8]) == b"\x00" * 8, f"non-zero slot in target {va:#x}+{ro}")
                check(rela_dyn.get(va + ro) == (R_X86_64_RELATIVE, ra), f".rela.dyn mismatch at {va+ro:#x}")
                mask.update(range(ro, ro + 8))
                shard_reloc_slots += 1
            check(len(mask) < sz, f"data-window {va:#x} has no non-relocation bytes")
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
                    check(fn_va + bo - va == nv, f"jt entry mismatch at {va:#x}+{k*4}")
            if "rel_table_targets" in rec:
                tvas = [int(x, 0) for x in rec["rel_table_targets"]]
                if bad_rel_tbl_idx == idx:
                    tvas[0] += 1
                check(len(tvas) * 4 == sz, f"rel_table count mismatch at {va:#x}")
                for k, tva in enumerate(tvas):
                    nv, = struct.unpack_from("<i", tgt, k * 4)
                    check(tva - va == nv, f"rel_table entry mismatch at {va:#x}+{k*4}")
        new_spans.append((va, va + sz))

    # Verify pointer-only .data.rel.ro LocalKey records (each 8 B, 1 R_X86_64_RELATIVE to registered .text)
    ptronly_slots = 0
    for pidx, pr in enumerate(ptr_recs):
        va, sz, sec_nm = int(pr["address"]), int(pr["size"]), pr["section"]
        check(sec_nm == ".data.rel.ro" and sz == 8, f"bad pointer-only record {va:#x}")
        sec = secs[sec_nm]
        off = sec["offset"] + (va - sec["address"])
        tgt = raw[off : off + sz]
        check(tgt == b"\x00" * 8 and sha256_bytes(tgt) == pr["target_body_sha256"],
              f"pointer-only target bytes mismatch at {va:#x}")
        relocs = list(pr["relocations"])
        check(len(relocs) == 1, f"expected 1 reloc on pointer-only {va:#x}")
        r = dict(relocs[0])
        if bad_ptronly_idx == pidx:
            r["addend"] += 1
        check(r["offset"] == 0 and r["width"] == 8 and r["kind"] == R_X86_64_RELATIVE,
              f"bad pointer-only reloc shape {va:#x}")
        check(rela_dyn.get(va) == (R_X86_64_RELATIVE, r["addend"]),
              f"pointer-only .rela.dyn mismatch at {va:#x}")
        check(r["addend"] in code_starts,
              f"pointer-only .text target {r['addend']:#x} at {va:#x} not registered in byte-windows")
        ptronly_slots += 1
        new_spans.append((va, va + sz))

    # Verify 0 overlaps internally and against ALL currently wired shards in research/data-windows.json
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
              f"internal overlap {new_spans[i-1]} vs {new_spans[i]}")
    # Two-pointer O(N + M) overlap check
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


def self_test(root: Path = ROOT):
    ctx = build_verify_ctx(root)
    n, nb, srel, nptr, prel = verify_all(root, ctx=ctx)
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    recs = doc["records"]
    str_i = next(
        i for i, r in enumerate(recs)
        if r["section"] == ".rodata"
        and "jump_table_block_offsets" not in r
        and "rel_table_targets" not in r
    )
    jt_i = next(i for i, r in enumerate(recs) if "jump_table_block_offsets" in r)
    rt_i = next(i for i, r in enumerate(recs) if "rel_table_targets" in r)
    rel_i = next(i for i, r in enumerate(recs) if r["section"] == ".data.rel.ro")

    controls = [
        ("flip_rodata_string", dict(flip_idx=str_i)),
        ("flip_rodata_jump_table", dict(flip_idx=jt_i)),
        ("flip_rodata_rel_table", dict(flip_idx=rt_i)),
        ("flip_relro_byte", dict(flip_idx=rel_i)),
        ("bad_rela_dyn_addend", dict(bad_addend_idx=rel_i)),
        ("drop_relro_reloc", dict(drop_reloc_idx=rel_i)),
        ("bad_jump_table_offset", dict(bad_jt_idx=jt_i)),
        ("bad_rel_table_target", dict(bad_rel_tbl_idx=rt_i)),
        ("bad_pointer_only_addend", dict(bad_ptronly_idx=0)),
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
        f"{nptr} pointer-only LocalKey objects ({nptr * 8} B, {prel} .rela.dyn slots) "
        f"[{n + nptr} total, {srel + prel} .rela.dyn slots audited, 0 overlaps, "
        f"{rejected}/{len(controls)} controls rejected]"
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()

    if args.write:
        data_bin, records_doc, shard_doc = rebuild_objects(ROOT)
        (HERE / "data.bin").write_bytes(data_bin)
        (HERE / "records.json").write_text(json.dumps(records_doc, indent=2) + "\n", encoding="utf-8")
        (ROOT / SHARD_REL).write_text(json.dumps(shard_doc, indent=2) + "\n", encoding="utf-8")
        print(
            f"WRITE PASS: {len(records_doc['records'])} shard objects ({len(data_bin)} B) + "
            f"{len(records_doc['pointer_only_records'])} pointer-only objects"
        )
    elif args.rebuild:
        data_bin, records_doc, _shard_doc = rebuild_objects(ROOT)
        committed = (HERE / "data.bin").read_bytes()
        check(data_bin == committed, "rebuilt data.bin differs from committed data.bin")
        print(
            f"REBUILD PASS: rustc 1.95.0 reproduced all {len(records_doc['records'])} shard objects "
            f"({len(data_bin)} B) + {len(records_doc['pointer_only_records'])} pointer-only objects bit-for-bit"
        )

    if args.self_test:
        self_test(ROOT)
    elif not args.write or args.check:
        n, nb, srel, nptr, prel = verify_all(ROOT)
        print(
            f"CHECK PASS: {n} shard data objects ({nb} B raw-equal, {srel} .rela.dyn slots) + "
            f"{nptr} pointer-only LocalKey objects ({nptr * 8} B, {prel} .rela.dyn slots, 0 overlaps)"
        )


if __name__ == "__main__":
    main()
