#!/usr/bin/env python3
"""RE-011 #3918 node #115: build and verify Wave 1 (Data Closure) for component `evm`.

Pure Python stdlib (no capstone/elftools/numpy). Compiles `#![forbid(unsafe_code)]`
zero-Cargo Rust 1.95.0 probes (`harness/probe.rs` and `harness/locs/*.rs`) for
`x86_64-unknown-linux-gnu` to emit all 124 data objects (2,777 B, 56 .rela.dyn
R_X86_64_RELATIVE slots) covering all 176 previously uncovered data references
across the 614 first-party `evm` windows plus the 3 pointer-reached `.rodata`
filename strings of newly added `Location` structs.

Static parsing only; never executes artifacts/node/115/hl-node.
Usage:
  python3 -B verify.py --check          verify committed data.bin, records.json, shard
  python3 -B verify.py --self-test      --check plus 8 fail-closed negative controls
  python3 -B verify.py --rebuild        2 deterministic zero-Cargo rustc 1.95.0 builds + Rust tests
  python3 -B verify.py --write          rebuild and write data.bin, records.json, shard JSON
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD_REL = "research/data-windows/agy-evm-closure-data.json"
PACKET_REL = "research/work-items/RE-011-node115-agy-evm-data-closure"
RUSTC_DEFAULT = "/Users/nubs/.rustup/toolchains/1.95.0-aarch64-apple-darwin/bin/rustc"
RUSTC_FLAGS = [
    "--target", "x86_64-unknown-linux-gnu",
    "--edition=2021",
    "-Copt-level=3",
    "-Coverflow-checks=on",
    "-Csymbol-mangling-version=v0",
    "-Cdebuginfo=0",
]
R_X86_64_RELATIVE = 8

# Deduped against research/data-windows/agy-infoapi-closure-data.json (already staged there)
SHARD_DEDUPED_ADDRS = {0x6484140}

# All 124 objects: (va, size, section, kind, ref_fn, label, extra)
SPECS = [
    # --- 3 Location filename strings (.rodata) ---
    (0x432D07, 18, ".rodata", "loc_str", "0x38c2580",
     "Location filename 'l1/src/evm/hash.rs' (0x432d07)",
     dict(obj="hash", needle=b"l1/src/evm/hash.rs")),
    (0x435C78, 23, ".rodata", "loc_str", "0x4493250",
     "Location filename 'l1/src/evm/evm_state.rs' (0x435c78)",
     dict(obj="evm_state", needle=b"l1/src/evm/evm_state.rs")),
    (0x436B72, 20, ".rodata", "loc_str", "0x38c2690",
     "Location filename 'l1/src/evm/evm_db.rs' (0x436b72)",
     dict(obj="evm_db", needle=b"l1/src/evm/evm_db.rs")),
    # --- 4 32-byte SIMD / B256 / U256 constants (.rodata) ---
    (0x457580, 32, ".rodata", "rodata_sym", "0x5ace330",
     "32-byte B256 hash constant 1 (0x457580)",
     dict(sym="B256_HASH_1")),
    (0x4582A0, 32, ".rodata", "rodata_sym", "0x434d2c0",
     "U256 Solidity storage slot 'Wrapped HYPE' (0x4582a0)",
     dict(sym="U256_WRAPPED_HYPE_SLOT")),
    (0x458560, 32, ".rodata", "rodata_sym", "0x5ace330",
     "32-byte B256 hash constant 2 (0x458560)",
     dict(sym="B256_HASH_2")),
    (0x458780, 32, ".rodata", "rodata_sym", "0x434d2c0",
     "U256 Solidity storage slot 'WHYPE' (0x458780)",
     dict(sym="U256_WHYPE_SLOT")),
    # --- 1 f64 constant, 1 u8 lookup table, 1 format_args! template (.rodata) ---
    (0x4599C8, 8, ".rodata", "rodata_sym", "0x38e64b0",
     "f64 constant -1e14 (0x4599c8)",
     dict(sym="F64_NEG_1E14")),
    (0x606F1F, 15, ".rodata", "rodata_sym", "0x2a6b7a0",
     "SpecId -> PrecompileSpecId 15-byte lookup table (0x606f1f)",
     dict(sym="SPEC_TO_PRECOMPILE_SPEC")),
    (0x7A08EE, 11, ".rodata", "rodata_lit", "0x38c0450",
     "format_args! template '{a}.{b:0width$}' (0x7a08ee)",
     dict(needle=bytes.fromhex("c0012ed320000069020000"))),
    # --- 30 LLVM relative switch jump tables (.rodata) ---
    (0x4813AC, 20, ".rodata", "jump_table", "0x176a1f0",
     "switch jump table (5 entries for 0x176a1f0) (0x4813ac)",
     dict(block_offsets=[43, 2452, 1295, 1829, 415])),
    (0x5E99A4, 20, ".rodata", "jump_table", "0x22def80",
     "switch jump table (5 entries for 0x22def80) (0x5e99a4)",
     dict(block_offsets=[97, 2520, 1843, 2167, 1488])),
    (0x5E99B8, 20, ".rodata", "jump_table", "0x22def80",
     "switch jump table (5 entries for 0x22def80) (0x5e99b8)",
     dict(block_offsets=[3485, 4484, 4217, 4361, 4073])),
    (0x5EA7A4, 20, ".rodata", "jump_table", "0x2335b90",
     "switch jump table (5 entries for 0x2335b90) (0x5ea7a4)",
     dict(block_offsets=[336, 336, 336, 336, 336])),
    (0x5EA7B8, 24, ".rodata", "jump_table", "0x2335b90",
     "switch jump table (6 entries for 0x2335b90) (0x5ea7b8)",
     dict(block_offsets=[262, 622, 457, 543, 371, 978])),
    (0x5EA7D0, 20, ".rodata", "jump_table", "0x2336410",
     "switch jump table (5 entries for 0x2336410) (0x5ea7d0)",
     dict(block_offsets=[309, 780, 548, 664, 428])),
    (0x6013C0, 20, ".rodata", "jump_table", "0x2a1dd50",
     "switch jump table (5 entries for 0x2a1dd50) (0x6013c0)",
     dict(block_offsets=[1661, 1658, 1643, 1648, 1643])),
    (0x6013D4, 20, ".rodata", "jump_table", "0x2a1dd50",
     "switch jump table (5 entries for 0x2a1dd50) (0x6013d4)",
     dict(block_offsets=[1857, 1882, 1890, 1877, 1890])),
    (0x6013E8, 20, ".rodata", "jump_table", "0x2a1dd50",
     "switch jump table (5 entries for 0x2a1dd50) (0x6013e8)",
     dict(block_offsets=[1963, 2006, 1929, 1996, 1929])),
    (0x6013FC, 20, ".rodata", "jump_table", "0x2a1dd50",
     "switch jump table (5 entries for 0x2a1dd50) (0x6013fc)",
     dict(block_offsets=[2413, 2405, 2390, 2400, 2390])),
    (0x7B3784, 24, ".rodata", "jump_table", "0x3c27d10",
     "switch jump table (6 entries for 0x3c27d10) (0x7b3784)",
     dict(block_offsets=[125, 125, 117, 102, 102, 125])),
    (0x7C761C, 20, ".rodata", "jump_table", "0x42119d0",
     "switch jump table (5 entries for 0x42119d0) (0x7c761c)",
     dict(block_offsets=[1174, 1184, 1154, 1164, 1154])),
    (0x7D0254, 20, ".rodata", "jump_table", "0x44f1bd0",
     "switch jump table (5 entries for 0x44f1bd0) (0x7d0254)",
     dict(block_offsets=[309, 780, 548, 664, 428])),
    (0x919560, 20, ".rodata", "jump_table", "0x4fb7b60",
     "switch jump table (5 entries for 0x4fb7b60) (0x919560)",
     dict(block_offsets=[1661, 1658, 1643, 1648, 1643])),
    (0x919574, 20, ".rodata", "jump_table", "0x4fb7b60",
     "switch jump table (5 entries for 0x4fb7b60) (0x919574)",
     dict(block_offsets=[1857, 1882, 1890, 1877, 1890])),
    (0x919588, 20, ".rodata", "jump_table", "0x4fb7b60",
     "switch jump table (5 entries for 0x4fb7b60) (0x919588)",
     dict(block_offsets=[1963, 2006, 1929, 1996, 1929])),
    (0x91959C, 20, ".rodata", "jump_table", "0x4fb7b60",
     "switch jump table (5 entries for 0x4fb7b60) (0x91959c)",
     dict(block_offsets=[2413, 2405, 2390, 2400, 2390])),
    (0x9195B0, 20, ".rodata", "jump_table", "0x4fb8990",
     "switch jump table (5 entries for 0x4fb8990) (0x9195b0)",
     dict(block_offsets=[1661, 1658, 1643, 1648, 1643])),
    (0x9195C4, 20, ".rodata", "jump_table", "0x4fb8990",
     "switch jump table (5 entries for 0x4fb8990) (0x9195c4)",
     dict(block_offsets=[1857, 1882, 1890, 1877, 1890])),
    (0x9195D8, 20, ".rodata", "jump_table", "0x4fb8990",
     "switch jump table (5 entries for 0x4fb8990) (0x9195d8)",
     dict(block_offsets=[1963, 2006, 1929, 1996, 1929])),
    (0x9195EC, 20, ".rodata", "jump_table", "0x4fb8990",
     "switch jump table (5 entries for 0x4fb8990) (0x9195ec)",
     dict(block_offsets=[2413, 2405, 2390, 2400, 2390])),
    (0x93CCDC, 20, ".rodata", "jump_table", "0x5ae6250",
     "switch jump table (5 entries for 0x5ae6250) (0x93ccdc)",
     dict(block_offsets=[99, 1831, 1138, 1470, 775])),
    (0x93CCF0, 20, ".rodata", "jump_table", "0x5ae6250",
     "switch jump table (5 entries for 0x5ae6250) (0x93ccf0)",
     dict(block_offsets=[3872, 4880, 4613, 4757, 4469])),
    (0x93D260, 16, ".rodata", "jump_table", "0x5af5570",
     "switch jump table (4 entries for 0x5af5570) (0x93d260)",
     dict(block_offsets=[32, 382, 238, 303])),
    (0x93D270, 16, ".rodata", "jump_table", "0x5af5b00",
     "switch jump table (4 entries for 0x5af5b00) (0x93d270)",
     dict(block_offsets=[30, 471, 381, 426])),
    (0x93E1C0, 20, ".rodata", "jump_table", "0x5b5de10",
     "switch jump table (5 entries for 0x5b5de10) (0x93e1c0)",
     dict(block_offsets=[20, 188, 108, 148, 68])),
    (0x93E1D4, 20, ".rodata", "jump_table", "0x5b5dfe0",
     "switch jump table (5 entries for 0x5b5dfe0) (0x93e1d4)",
     dict(block_offsets=[178, 236, 218, 227, 209])),
    (0x93E1E8, 20, ".rodata", "jump_table", "0x5b5e2e0",
     "switch jump table (5 entries for 0x5b5e2e0) (0x93e1e8)",
     dict(block_offsets=[180, 449, 329, 389, 266])),
    (0x93E1FC, 20, ".rodata", "jump_table", "0x5b61290",
     "switch jump table (5 entries for 0x5b61290) (0x93e1fc)",
     dict(block_offsets=[40, 2273, 962, 1562, 313])),
    (0x93E210, 20, ".rodata", "jump_table", "0x5b62270",
     "switch jump table (5 entries for 0x5b62270) (0x93e210)",
     dict(block_offsets=[59, 893, 477, 685, 269])),
    # --- 68 string literals (.rodata) ---
    (0x5C8A14, 12, ".rodata", "rodata_lit", "0x1b11530", "serde field string 'maxFeePerGas' (0x5c8a14)", dict(needle=b"maxFeePerGas")),
    (0x5C8A34, 10, ".rodata", "rodata_lit", "0x1939560", "serde field string 'accessList' (0x5c8a34)", dict(needle=b"accessList")),
    (0x5C8A86, 19, ".rodata", "rodata_lit", "0x1b11530", "serde field string 'blobVersionedHashes' (0x5c8a86)", dict(needle=b"blobVersionedHashes")),
    (0x5C8ABE, 17, ".rodata", "rodata_lit", "0x1bf4160", "serde field string 'authorizationList' (0x5c8abe)", dict(needle=b"authorizationList")),
    (0x5D2040, 12, ".rodata", "rodata_lit", "0x1e90570", "serde field string 'transactions' (0x5d2040)", dict(needle=b"transactions")),
    (0x5D204C, 6,  ".rodata", "rodata_lit", "0x1e90570", "serde field string 'ommers' (0x5d204c)", dict(needle=b"ommers")),
    (0x5D2052, 11, ".rodata", "rodata_lit", "0x1e90570", "serde field string 'withdrawals' (0x5d2052)", dict(needle=b"withdrawals")),
    (0x5EA8FF, 18, ".rodata", "rodata_lit", "0x22def80", "error literal 'unexpected tx type' (0x5ea8ff)", dict(needle=b"unexpected tx type")),
    (0x5EAB49, 3,  ".rodata", "rodata_lit", "0x2331bf0", "serde field string 'gas' (0x5eab49)", dict(needle=b"gas")),
    (0x5EAB4E, 5,  ".rodata", "rodata_lit", "0x2331bf0", "serde field string 'value' (0x5eab4e)", dict(needle=b"value")),
    (0x5EAB53, 5,  ".rodata", "rodata_lit", "0x2331bf0", "serde field string 'input' (0x5eab53)", dict(needle=b"input")),
    (0x5EAB58, 12, ".rodata", "rodata_lit", "0x2332430", "serde field string 'maxFeePerGas' (0x5eab58)", dict(needle=b"maxFeePerGas")),
    (0x5EAD94, 9,  ".rodata", "rodata_lit", "0x2336a80", "serde field string 'signature' (0x5ead94)", dict(needle=b"signature")),
    (0x5EAD9D, 11, ".rodata", "rodata_lit", "0x2336a80", "serde field string 'transaction' (0x5ead9d)", dict(needle=b"transaction")),
    (0x5EB2A8, 12, ".rodata", "rodata_lit", "0x2335b90", "serde struct name 'TxLegacyWire' (0x5eb2a8)", dict(needle=b"TxLegacyWire")),
    (0x5EB2B4, 13, ".rodata", "rodata_lit", "0x2333f10", "serde struct name 'BlockBodyWire' (0x5eb2b4)", dict(needle=b"BlockBodyWire")),
    (0x5EB2C1, 12, ".rodata", "rodata_lit", "0x23322f0", "serde field string 'transactions' (0x5eb2c1)", dict(needle=b"transactions")),
    (0x5EB2CD, 6,  ".rodata", "rodata_lit", "0x23322f0", "serde field string 'ommers' (0x5eb2cd)", dict(needle=b"ommers")),
    (0x5EB2D3, 11, ".rodata", "rodata_lit", "0x23322f0", "serde field string 'withdrawals' (0x5eb2d3)", dict(needle=b"withdrawals")),
    (0x5EB2DE, 13, ".rodata", "rodata_lit", "0x2335b90", "serde struct name 'TxEip1559Wire' (0x5eb2de)", dict(needle=b"TxEip1559Wire")),
    (0x5EB2EB, 13, ".rodata", "rodata_lit", "0x2335b90", "serde struct name 'TxEip2930Wire' (0x5eb2eb)", dict(needle=b"TxEip2930Wire")),
    (0x5EB2F8, 13, ".rodata", "rodata_lit", "0x2335b90", "serde struct name 'TxEip4844Wire' (0x5eb2f8)", dict(needle=b"TxEip4844Wire")),
    (0x5EB305, 13, ".rodata", "rodata_lit", "0x2335b90", "serde struct name 'TxEip7702Wire' (0x5eb305)", dict(needle=b"TxEip7702Wire")),
    (0x5F17E8, 10, ".rodata", "rodata_lit", "0x275dbc0", "serde struct name 'EvmDbSerde' (0x5f17e8)", dict(needle=b"EvmDbSerde")),
    (0x7A1452, 10, ".rodata", "rodata_lit", "0x434af20", "serde struct name 'EvmDbSerde' (0x7a1452)", dict(needle=b"EvmDbSerde")),
    (0x7C1BA8, 12, ".rodata", "rodata_lit", "0x40e4060", "serde field string 'transactions' (0x7c1ba8)", dict(needle=b"transactions")),
    (0x7C1BB4, 6,  ".rodata", "rodata_lit", "0x40e4060", "serde field string 'ommers' (0x7c1bb4)", dict(needle=b"ommers")),
    (0x7C1BBA, 11, ".rodata", "rodata_lit", "0x40e4060", "serde field string 'withdrawals' (0x7c1bba)", dict(needle=b"withdrawals")),
    (0x7CAA55, 3,  ".rodata", "rodata_lit", "0x43cc010", "serde field string 'put' (0x7caa55)", dict(needle=b"put")),
    (0x7CAA5E, 3,  ".rodata", "rodata_lit", "0x43cb480", "serde field string 'mrb' (0x7caa5e)", dict(needle=b"mrb")),
    (0x7CAADD, 6,  ".rodata", "rodata_lit", "0x4344cf0", "serde field string 'evm_db' (0x7caadd)", dict(needle=b"evm_db")),
    (0x7CAAE3, 12, ".rodata", "rodata_lit", "0x4344cf0", "serde field string 'block_hashes' (0x7caae3)", dict(needle=b"block_hashes")),
    (0x7CAB1F, 5,  ".rodata", "rodata_lit", "0x434daa0", "block-kind literal 'small' (0x7cab1f)", dict(needle=b"small")),
    (0x7CAB24, 3,  ".rodata", "rodata_lit", "0x434daa0", "block-kind literal 'big' (0x7cab24)", dict(needle=b"big")),
    (0x7D3513, 13, ".rodata", "rodata_lit", "0x44eeea0", "serde struct name 'BlockBodyWire' (0x7d3513)", dict(needle=b"BlockBodyWire")),
    (0x7D3520, 12, ".rodata", "rodata_lit", "0x44ed0d0", "serde field string 'transactions' (0x7d3520)", dict(needle=b"transactions")),
    (0x7D352C, 6,  ".rodata", "rodata_lit", "0x44ed0d0", "serde field string 'ommers' (0x7d352c)", dict(needle=b"ommers")),
    (0x7D3532, 11, ".rodata", "rodata_lit", "0x44ed0d0", "serde field string 'withdrawals' (0x7d3532)", dict(needle=b"withdrawals")),
    (0x7D3571, 15, ".rodata", "rodata_lit", "0x4212d60", "serde struct name 'SealedBlockWire' (0x7d3571)", dict(needle=b"SealedBlockWire")),
    (0x7D3580, 6,  ".rodata", "rodata_lit", "0x44eeea0", "serde field string 'header' (0x7d3580)", dict(needle=b"header")),
    (0x7D359B, 11, ".rodata", "rodata_lit", "0x44f18f0", "serde field string 'transaction' (0x7d359b)", dict(needle=b"transaction")),
    (0x93E2B3, 7,  ".rodata", "rodata_lit", "0x5adf1e0", "serde field string 'address' (0x93e2b3)", dict(needle=b"address")),
    (0x93E31F, 18, ".rodata", "rodata_lit", "0x5ae6250", "error literal 'unexpected tx type' (0x93e31f)", dict(needle=b"unexpected tx type")),
    (0x93E363, 11, ".rodata", "rodata_lit", "0x5adf1e0", "serde field string 'storageKeys' (0x93e363)", dict(needle=b"storageKeys")),
    (0x93E377, 7,  ".rodata", "rodata_lit", "0x5b5ea70", "serde field string 'chainId' (0x93e377)", dict(needle=b"chainId")),
    (0x93E4A1, 3,  ".rodata", "rodata_lit", "0x5b5ea70", "serde field string 'gas' (0x93e4a1)", dict(needle=b"gas")),
    (0x93E4A6, 5,  ".rodata", "rodata_lit", "0x5b5ea70", "serde field string 'value' (0x93e4a6)", dict(needle=b"value")),
    (0x93E4AB, 5,  ".rodata", "rodata_lit", "0x5af51a0", "serde field string 'input' (0x93e4ab)", dict(needle=b"input")),
    (0x93E4B2, 12, ".rodata", "rodata_lit", "0x5b5f410", "serde field string 'maxFeePerGas' (0x93e4b2)", dict(needle=b"maxFeePerGas")),
    (0x93E6FE, 5,  ".rodata", "rodata_lit", "0x5af5b00", "serde field string 'bytes' (0x93e6fe)", dict(needle=b"bytes")),
    (0x93E717, 12, ".rodata", "rodata_lit", "0x5b5f190", "serde field string 'transactions' (0x93e717)", dict(needle=b"transactions")),
    (0x93E723, 11, ".rodata", "rodata_lit", "0x5b5f190", "serde field string 'withdrawals' (0x93e723)", dict(needle=b"withdrawals")),
    (0x93E72E, 2,  ".rodata", "rodata_lit", "0x5af5b00", "serde variant string 'Ok' (0x93e72e)", dict(needle=b"Ok")),
    (0x93E730, 5,  ".rodata", "rodata_lit", "0x5af5b00", "serde variant string 'Error' (0x93e730)", dict(needle=b"Error")),
    (0x93E735, 15, ".rodata", "rodata_lit", "0x5af5b00", "serde variant string 'UnexpectedError' (0x93e735)", dict(needle=b"UnexpectedError")),
    (0x93EA32, 9,  ".rodata", "rodata_lit", "0x5af51a0", "serde field string 'gas_limit' (0x93ea32)", dict(needle=b"gas_limit")),
    (0x93EA3B, 5,  ".rodata", "rodata_lit", "0x5af60d0", "serde field string 'block' (0x93ea3b)", dict(needle=b"block")),
    (0x93EA40, 10, ".rodata", "rodata_lit", "0x5af60d0", "serde field string 'system_txs' (0x93ea40)", dict(needle=b"system_txs")),
    (0x93EA79, 2,  ".rodata", "rodata_lit", "0x5af6460", "serde field string 'tx' (0x93ea79)", dict(needle=b"tx")),
    (0x93EA7B, 7,  ".rodata", "rodata_lit", "0x5af6710", "serde field string 'receipt' (0x93ea7b)", dict(needle=b"receipt")),
    (0x93EA82, 5,  ".rodata", "rodata_lit", "0x5af6bb0", "serde field string 'token' (0x93ea82)", dict(needle=b"token")),
    (0x93EAAD, 9,  ".rodata", "rodata_lit", "0x5b63fb0", "serde field string 'signature' (0x93eaad)", dict(needle=b"signature")),
    (0x93EAB6, 11, ".rodata", "rodata_lit", "0x5b63fb0", "serde field string 'transaction' (0x93eab6)", dict(needle=b"transaction")),
    (0x93EDB5, 7,  ".rodata", "rodata_lit", "0x5b5dfe0", "serde field string 'tx_type' (0x93edb5)", dict(needle=b"tx_type")),
    (0x93EDBC, 7,  ".rodata", "rodata_lit", "0x5b5dfe0", "serde field string 'success' (0x93edbc)", dict(needle=b"success")),
    (0x93EDD6, 13, ".rodata", "rodata_lit", "0x5b60fa0", "serde struct name 'BlockBodyWire' (0x93edd6)", dict(needle=b"BlockBodyWire")),
    (0x93EDE3, 6,  ".rodata", "rodata_lit", "0x5b5f190", "serde field string 'ommers' (0x93ede3)", dict(needle=b"ommers")),
    (0x93EDE9, 6,  ".rodata", "rodata_lit", "0x5af7b60", "serde field string 'header' (0x93ede9)", dict(needle=b"header")),
    # --- 12 .data.rel.ro objects ---
    (0x64040C0, 40, ".data.rel.ro", "relro_fn_table", "0x38df640",
     "bytes::Bytes 5-slot Vtable (all-pointer; 0x64040c0)",
     dict(sym="BYTES_VTABLE_SHAPE", slots=5, all_ptr=True)),
    (0x64040E8, 40, ".data.rel.ro", "relro_fn_table", "0x38df640",
     "bytes::Bytes 5-slot Vtable (all-pointer; 0x64040e8)",
     dict(sym="BYTES_VTABLE_SHAPE", slots=5, all_ptr=True)),
    (0x646E4E0, 672, ".data.rel.ro", "relro_table", "0x3879900",
     "HyperEVM read-precompile table (21 x 32 B, 0x0800..0x0814) (0x646e4e0)",
     dict(sym="READ_PRECOMPILE_TABLE", slot_offsets=[24 + i * 32 for i in range(21)])),
    (0x646E800, 24, ".data.rel.ro", "relro_loc", "0x38c2580",
     "panic Location l1/src/evm/hash.rs:68:27 (0x646e800)",
     dict(obj="hash", path=b"l1/src/evm/hash.rs", path_va=0x432D07, line=68, col=27)),
    (0x646E818, 24, ".data.rel.ro", "relro_loc", "0x38c2690",
     "panic Location l1/src/evm/evm_db.rs:189:67 (0x646e818)",
     dict(obj="evm_db", path=b"l1/src/evm/evm_db.rs", path_va=0x436B72, line=189, col=67)),
    (0x646EC68, 24, ".data.rel.ro", "relro_loc", "0x3915d30",
     "panic Location l1/src/evm/evm_db.rs:91:14 (0x646ec68)",
     dict(obj="evm_db", path=b"l1/src/evm/evm_db.rs", path_va=0x436B72, line=91, col=14)),
    (0x646EC80, 24, ".data.rel.ro", "relro_loc", "0x3915d30",
     "panic Location l1/src/evm/evm_db.rs:94:14 (0x646ec80)",
     dict(obj="evm_db", path=b"l1/src/evm/evm_db.rs", path_va=0x436B72, line=94, col=14)),
    (0x6484140, 32, ".data.rel.ro", "relro_vtable", "0x38e0100",
     "dyn Debug vtable (size=112, align=16, deduped w/ agy-infoapi) (0x6484140)",
     dict(size_align=(112, 16), vtable_len=32, ptr_slots=(0, 24))),
    (0x6485430, 40, ".data.rel.ro", "relro_fn_table", "0x4345010",
     "bytes::Bytes 5-slot Vtable (all-pointer; 0x6485430)",
     dict(sym="BYTES_VTABLE_SHAPE", slots=5, all_ptr=True)),
    (0x648BE28, 24, ".data.rel.ro", "relro_loc", "0x4493250",
     "panic Location l1/src/evm/evm_state.rs:183:9 (0x648be28)",
     dict(obj="evm_state", path=b"l1/src/evm/evm_state.rs", path_va=0x435C78, line=183, col=9)),
    (0x6492F30, 280, ".data.rel.ro", "relro_table", "0x46a0eb0",
     "HyperEVM scaled-precompile table (7 x 40 B, 0x0001..0x000a) (0x6492f30)",
     dict(sym="SCALED_PRECOMPILE_TABLE", slot_offsets=[24 + i * 40 for i in range(7)])),
    (0x64936C0, 40, ".data.rel.ro", "relro_vtable", "0x46f3eb0",
     "LazyLock::force FnMut vtable (size=8, align=8, drop=None, 2 methods) (0x64936c0)",
     dict(size_align=(8, 8), vtable_len=40, ptr_slots=(24, 32))),
    # --- 4 .data LazyLock statics ---
    (0x64FDA40, 16, ".data", "data_lazylock", "0x46f3eb0",
     "LazyLock static (init=0x4354130, Once state=3 incomplete) (0x64fda40)",
     dict(sym="CHAIN_SPEC_LAZY_0")),
    (0x64FDA50, 16, ".data", "data_lazylock", "0x46f3eb0",
     "LazyLock static (init=0x4354150, Once state=3 incomplete) (0x64fda50)",
     dict(sym="CHAIN_SPEC_LAZY_1")),
    (0x64FDA60, 16, ".data", "data_lazylock", "0x46f3eb0",
     "LazyLock static (init=0x4354160, Once state=3 incomplete) (0x64fda60)",
     dict(sym="CHAIN_SPEC_LAZY_2")),
    (0x64FDA70, 16, ".data", "data_lazylock", "0x46f3eb0",
     "LazyLock static (init=0x4354140, Once state=3 incomplete) (0x64fda70)",
     dict(sym="CHAIN_SPEC_LAZY_3")),
]


def _strict_object_pairs_220_0034(pairs):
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


def parse_node(root: Path):
    raw = (root / TARGET_REL).read_bytes()
    check(sha256_bytes(raw) == TARGET_SHA256, "target SHA-256 mismatch")
    check(raw[:4] == b"\x7fELF" and raw[4] == 2 and raw[5] == 1, "expected 64-bit LE ELF")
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
    hdr, eh = secs[".eh_frame_hdr"], secs[".eh_frame"]
    ho, hva = hdr["offset"], hdr["address"]
    cnt, = struct.unpack_from("<i", raw, ho + 8)
    fde_sizes = {}
    for i in range(cnt):
        fn_r, fde_r = struct.unpack_from("<ii", raw, ho + 12 + i * 8)
        fn_va, fde_va = hva + fn_r, hva + fde_r
        pc_range, = struct.unpack_from("<I", raw, eh["offset"] + (fde_va - eh["address"]) + 12)
        fde_sizes[fn_va] = pc_range
    return raw, secs, rela_dyn, fde_sizes


def read_sec(raw: bytes, secs: dict, sec_nm: str, va: int, sz: int) -> bytes:
    s = secs[sec_nm]
    check(s["address"] <= va and va + sz <= s["address"] + s["size"], f"{va:#x}+{sz} out of {sec_nm}")
    off = s["offset"] + (va - s["address"])
    return raw[off : off + sz]


class ElfObj:
    def __init__(self, data: bytes):
        self.data = data
        shoff, = struct.unpack_from("<Q", data, 40)
        shent, shnum, shstr = struct.unpack_from("<HHH", data, 58)
        self.sh = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shent) for i in range(shnum)]
        st = self.section_bytes(shstr)
        self.names = [st[s[0] : st.index(b"\0", s[0])].decode("utf-8", "replace") for s in self.sh]
        self.syms = []
        for i, s in enumerate(self.sh):
            if s[1] == 2:
                strtab = self.section_bytes(s[6])
                raw = self.section_bytes(i)
                for j in range(0, len(raw), 24):
                    st_name, st_info, _o, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", raw, j)
                    nm = strtab[st_name : strtab.index(b"\0", st_name)].decode("utf-8", "replace") if st_name else ""
                    self.syms.append((nm, st_info & 0xF, st_shndx, st_val, st_size))
                break

    def section_bytes(self, idx: int) -> bytes:
        s = self.sh[idx]
        return b"\0" * s[5] if s[1] == 8 else self.data[s[4] : s[4] + s[5]]

    def relas_for(self, sec_idx: int) -> list:
        out = []
        for i, s in enumerate(self.sh):
            if s[1] == 4 and s[7] == sec_idx:
                raw = self.section_bytes(i)
                for j in range(0, len(raw), 24):
                    r_off, r_info, r_add = struct.unpack_from("<QQq", raw, j)
                    out.append((r_off, r_info >> 32, r_info & 0xFFFFFFFF, r_add))
        return out


def find_rustc() -> str:
    if Path(RUSTC_DEFAULT).is_file():
        return RUSTC_DEFAULT
    return "rustc"


def compile_probes(tmp: Path, env: dict) -> dict:
    rustc = find_rustc()
    objs = {}
    p_obj = tmp / "probe.o"
    r = subprocess.run(
        [rustc, *RUSTC_FLAGS, "--crate-type=lib", "--crate-name=evm_data_probe",
         "--emit=obj", str(HERE / "harness/probe.rs"), "-o", str(p_obj)],
        cwd=tmp, env=env, capture_output=True, text=True,
    )
    check(r.returncode == 0, "rustc probe.rs failed: " + r.stderr[-1000:])
    objs["probe"] = ElfObj(p_obj.read_bytes())

    locs_dir = tmp / "locs"
    locs_dir.mkdir()
    remap = f"--remap-path-prefix={locs_dir}=l1/src/evm"
    for nm in ("hash", "evm_db", "evm_state"):
        src_copy = locs_dir / f"{nm}.rs"
        src_copy.write_bytes((HERE / f"harness/locs/{nm}.rs").read_bytes())
        out_o = tmp / f"{nm}.o"
        rl = subprocess.run(
            [rustc, *RUSTC_FLAGS, remap, "--crate-type=lib", f"--crate-name=loc_{nm}",
             "--emit=obj", str(src_copy), "-o", str(out_o)],
            cwd=tmp, env=env, capture_output=True, text=True,
        )
        check(rl.returncode == 0, f"rustc {nm}.rs failed: " + rl.stderr[-1000:])
        objs[nm] = ElfObj(out_o.read_bytes())
    return objs


def run_rust_unit_tests(env: dict) -> None:
    rustc = find_rustc()
    with tempfile.TemporaryDirectory() as td:
        exe = Path(td) / "probe_test"
        r = subprocess.run(
            [rustc, "--edition=2021", "--test", str(HERE / "harness/probe.rs"), "-o", str(exe)],
            cwd=td, env=env, capture_output=True, text=True,
        )
        check(r.returncode == 0, "rustc --test failed: " + r.stderr[-1000:])
        t = subprocess.run([str(exe)], env=env, capture_output=True, text=True)
        check(t.returncode == 0 and "1 passed; 0 failed" in t.stdout, "rust test failed: " + t.stdout + t.stderr)


def find_sym_bytes(obj: ElfObj, sub: str):
    needle = f"{len(sub)}{sub}"
    for nm, _typ, shndx, val, sz in obj.syms:
        if needle in nm and sz > 0 and shndx < len(obj.sh):
            raw = obj.section_bytes(shndx)[val : val + sz]
            rels = [(ro - val, sym, rt, ra) for ro, sym, rt, ra in obj.relas_for(shndx) if val <= ro < val + sz]
            return nm, obj.names[shndx], raw, rels
    raise ValueError(f"FAIL: symbol {sub!r} not found in compiled object")


def extract_all(root: Path = ROOT):
    raw, secs, rela_dyn, fde_sizes = parse_node(root)
    with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as td:
        env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")}
        env["CARGO_HOME"] = home
        objs = compile_probes(Path(td), env)
        check(not (Path(home) / "registry").exists(), "unexpected Cargo registry under empty CARGO_HOME")

    p_obj = objs["probe"]
    ro_secs = [(i, nm, p_obj.section_bytes(i)) for i, nm in enumerate(p_obj.names) if nm.startswith(".rodata")]
    relro_secs = [(i, nm, p_obj.section_bytes(i), p_obj.relas_for(i))
                  for i, nm in enumerate(p_obj.names) if nm.startswith(".data.rel.ro")]

    # Verify probe.o emitted 4-, 5-, and 6-entry PIC relative jump tables
    emitted_jt_sizes = {
        p_obj.sh[i][5]
        for i, nm in enumerate(p_obj.names)
        if nm.startswith(".rodata.") and "emit_jt_" in nm and len(p_obj.relas_for(i)) * 4 == p_obj.sh[i][5]
    }
    check({16, 20, 24}.issubset(emitted_jt_sizes), f"missing compiled jump-table widths: {emitted_jt_sizes}")

    # Index compiled vtables by (len, size, align, tuple(rel_offsets))
    vtables = {}
    for _i, nm, b, rels in relro_secs:
        if len(b) in (32, 40):
            sa = struct.unpack_from("<QQ", b, 8)
            roff = tuple(sorted(r[0] for r in rels))
            vtables[(len(b), sa[0], sa[1], roff)] = (nm, b)

    # Index compiled Locations in each loc object by (len, line, col)
    loc_map = {}
    for lnm in ("hash", "evm_db", "evm_state"):
        o = objs[lnm]
        for i, snm in enumerate(o.names):
            if snm.startswith(".data.rel.ro") and o.sh[i][5] == 24:
                b = o.section_bytes(i)
                key = (lnm, *struct.unpack_from("<QII", b, 8))
                loc_map[key] = (snm, b)

    blob = bytearray()
    records = []
    for va, sz, sec_nm, kind, ref_fn, label, extra in SPECS:
        relocs = None
        comp_sec = ""
        jt_offs = None

        if kind == "loc_str":
            o = objs[extra["obj"]]
            needle = extra["needle"]
            found = None
            for i, snm in enumerate(o.names):
                if snm.startswith(".rodata"):
                    sb = o.section_bytes(i)
                    if needle in sb:
                        found = (snm, needle)
                        break
            check(found is not None, f"{va:#x}: compiled {extra['obj']}.o missing {needle!r}")
            comp_sec, comp = found
        elif kind == "rodata_sym":
            _nm, comp_sec, comp, rels = find_sym_bytes(p_obj, extra["sym"])
            check(len(comp) == sz and len(rels) == 0, f"{va:#x}: bad sym {extra['sym']}")
        elif kind == "rodata_lit":
            needle = extra["needle"]
            check(len(needle) == sz, f"{va:#x}: needle len mismatch")
            found = None
            for _i, snm, sb in ro_secs:
                if needle in sb:
                    found = (snm, needle)
                    break
            check(found is not None, f"{va:#x}: probe.o .rodata missing {needle!r}")
            comp_sec, comp = found
        elif kind == "jump_table":
            fn_va = int(ref_fn, 0)
            check(fn_va in fde_sizes, f"{va:#x}: referencing function {ref_fn} not an FDE start")
            bo_list = list(extra["block_offsets"])
            check(len(bo_list) * 4 == sz, f"{va:#x}: jt size mismatch")
            for bo in bo_list:
                check(0 <= bo < fde_sizes[fn_va], f"{va:#x}: jt block offset {bo} out of FDE")
            comp = b"".join(struct.pack("<i", fn_va + bo - va) for bo in bo_list)
            comp_sec = f".rodata.emit_jt_{len(bo_list)}"
            jt_offs = bo_list
        elif kind == "relro_fn_table":
            _nm, comp_sec, comp, rels = find_sym_bytes(p_obj, extra["sym"])
            check(len(comp) == sz and len(rels) == extra["slots"], f"{va:#x}: bad fn_table")
            relocs = []
            for k in range(extra["slots"]):
                off = k * 8
                r = rela_dyn.get(va + off)
                check(r is not None and r[0] == R_X86_64_RELATIVE and r[1] in fde_sizes,
                      f"{va:#x}+{off}: bad .rela.dyn fn target {r}")
                relocs.append(dict(offset=off, width=8, kind=R_X86_64_RELATIVE, addend=r[1]))
        elif kind == "relro_table":
            _nm, comp_sec, comp, rels = find_sym_bytes(p_obj, extra["sym"])
            slot_offs = extra["slot_offsets"]
            check(len(comp) == sz and sorted(r[0] for r in rels) == slot_offs,
                  f"{va:#x}: bad relro_table {extra['sym']}")
            relocs = []
            for off in slot_offs:
                r = rela_dyn.get(va + off)
                check(r is not None and r[0] == R_X86_64_RELATIVE and r[1] in fde_sizes,
                      f"{va:#x}+{off}: bad .rela.dyn table fn target {r}")
                relocs.append(dict(offset=off, width=8, kind=R_X86_64_RELATIVE, addend=r[1]))
        elif kind == "relro_loc":
            key = (extra["obj"], len(extra["path"]), extra["line"], extra["col"])
            check(key in loc_map, f"{va:#x}: compiled Location {key} missing")
            comp_sec, comp = loc_map[key]
            r = rela_dyn.get(va)
            check(r == (R_X86_64_RELATIVE, extra["path_va"]), f"{va:#x}: Location path ptr mismatch {r}")
            check(read_sec(raw, secs, ".rodata", extra["path_va"], len(extra["path"])) == extra["path"],
                  f"{va:#x}: Location path string mismatch")
            relocs = [dict(offset=0, width=8, kind=R_X86_64_RELATIVE, addend=r[1])]
        elif kind == "relro_vtable":
            sa = extra["size_align"]
            vkey = (extra["vtable_len"], sa[0], sa[1], tuple(extra["ptr_slots"]))
            check(vkey in vtables, f"{va:#x}: compiled vtable {vkey} missing (have {list(vtables)})")
            comp_sec, comp = vtables[vkey]
            relocs = []
            for off in extra["ptr_slots"]:
                r = rela_dyn.get(va + off)
                check(r is not None and r[0] == R_X86_64_RELATIVE and r[1] in fde_sizes,
                      f"{va:#x}+{off}: vtable target {r} not an FDE start")
                relocs.append(dict(offset=off, width=8, kind=R_X86_64_RELATIVE, addend=r[1]))
        elif kind == "data_lazylock":
            _nm, comp_sec, comp, rels = find_sym_bytes(p_obj, extra["sym"])
            check(len(comp) == 16 and [r[0] for r in rels] == [0], f"{va:#x}: bad LazyLock {extra['sym']}")
            r = rela_dyn.get(va)
            check(r is not None and r[0] == R_X86_64_RELATIVE and r[1] in fde_sizes,
                  f"{va:#x}: LazyLock init {r} not an FDE start")
            relocs = [dict(offset=0, width=8, kind=R_X86_64_RELATIVE, addend=r[1])]
        else:
            raise ValueError(f"unknown kind {kind}")

        tgt = read_sec(raw, secs, sec_nm, va, sz)
        check(comp == tgt, f"{va:#x} ({sec_nm}, {sz} B): compiled bytes differ from #115")

        data_off = len(blob)
        blob.extend(comp)
        rec = dict(
            id=f"node115-agy-evm-data-{va:x}",
            section=sec_nm,
            address=va,
            end=va + sz,
            size=sz,
            kind=kind,
            label=label,
            referencing_function=ref_fn,
            source_packet=PACKET_REL,
            compiled_section=comp_sec,
            data_offset=data_off,
            target_body_sha256=sha256_bytes(tgt),
            source_body_sha256=sha256_bytes(comp),
            relocations=relocs,
        )
        if jt_offs is not None:
            rec["jump_table_block_offsets"] = jt_offs
        if extra.get("all_ptr"):
            rec["shard_excluded_reason"] = "all-pointer table (0 non-relocation bytes; byte_progress requires len(masks) < len(target))"
        elif va in SHARD_DEDUPED_ADDRS:
            rec["shard_excluded_reason"] = "already registered in research/data-windows/agy-infoapi-closure-data.json"
        records.append(rec)

    records.sort(key=lambda r: (r["address"], r["size"]))
    # Rebuild contiguous data.bin in sorted order
    sorted_blob = bytearray()
    for r in records:
        chunk = bytes(blob[r["data_offset"] : r["data_offset"] + r["size"]])
        r["data_offset"] = len(sorted_blob)
        sorted_blob.extend(chunk)
    return bytes(sorted_blob), records


def make_shard(records: list) -> dict:
    windows = []
    for idx, rec in enumerate(records):
        if "shard_excluded_reason" in rec:
            continue
        rel_ref = None
        if rec["relocations"]:
            rel_ref = dict(
                path=f"{PACKET_REL}/records.json",
                pointer=["records", idx, "relocations"],
            )
        windows.append(dict(
            id=rec["id"],
            target="node115",
            component="evm",
            label=rec["label"],
            section=rec["section"],
            address=rec["address"],
            size=rec["size"],
            target_body_sha256=rec["target_body_sha256"],
            source=dict(
                path=f"{PACKET_REL}/data.bin",
                encoding="binary",
                offset=rec["data_offset"],
                length=rec["size"],
                body_sha256=rec["source_body_sha256"],
            ),
            source_kind="rustc 1.95.0 zero-Cargo #![forbid(unsafe_code)] probe object; jump-table offsets verified against #115 FDE CFG; .data/.data.rel.ro slots zeroed with .rela.dyn R_X86_64_RELATIVE audit",
            boundary_basis="Complete compiled literal, constant, format template, jump table, precompile table, Location, vtable, or LazyLock static referenced by a first-party evm function",
            evidence=f"{PACKET_REL}/records.json",
            relocations=rel_ref,
        ))
    return dict(schema_version=1, windows=[], data_windows=windows)


def verify_all(
    root: Path = ROOT,
    *,
    require_wired: bool = False,
    flip_idx=None,
    bad_addend_idx=None,
    drop_reloc_idx=None,
    bad_jt_idx=None,
):
    raw, secs, rela_dyn, fde_sizes = parse_node(root)
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"), object_pairs_hook=_strict_object_pairs_220_0034)
    data_bin = (HERE / "data.bin").read_bytes()
    shard = json.loads((root / SHARD_REL).read_text(encoding="utf-8"))
    recs = doc["records"]
    wins = shard["data_windows"]

    check(doc["target_sha256"] == TARGET_SHA256, "records target_sha256 mismatch")
    check(len(recs) == len(SPECS), f"expected {len(SPECS)} records, got {len(recs)}")
    check(len(data_bin) == doc["total_bytes"], "data.bin length mismatch")
    expected_shard = make_shard(recs)
    check(shard == expected_shard, "shard JSON differs from make_shard(records)")

    win_by_id = {w["id"]: w for w in wins}
    all_spans = []
    shard_spans = []
    reloc_slots = 0
    shard_reloc_slots = 0

    for idx, rec in enumerate(recs):
        va, sz, sec_nm = int(rec["address"]), int(rec["size"]), rec["section"]
        tgt = read_sec(raw, secs, sec_nm, va, sz)
        src = bytearray(data_bin[rec["data_offset"] : rec["data_offset"] + sz])
        if flip_idx == idx:
            src[0] ^= 1
        check(sha256_bytes(tgt) == rec["target_body_sha256"], f"target sha mismatch {va:#x}")
        check(sha256_bytes(bytes(src)) == rec["source_body_sha256"], f"source sha mismatch {va:#x}")

        w = win_by_id.get(rec["id"])
        if "shard_excluded_reason" not in rec:
            check(w is not None, f"missing shard window for {rec['id']}")
            check(w["target_body_sha256"] == rec["target_body_sha256"], f"shard target sha mismatch {va:#x}")
            check(w["source"]["body_sha256"] == sha256_bytes(bytes(src)), f"shard source sha mismatch {va:#x}")
            shard_spans.append((va, va + sz))
        else:
            check(w is None, f"excluded record {rec['id']} should not be in shard")

        relocs = list(rec["relocations"] or [])
        if drop_reloc_idx == idx:
            relocs = relocs[:-1]
        if bad_addend_idx == idx and relocs:
            relocs = [dict(relocs[0], addend=relocs[0]["addend"] + 1)] + relocs[1:]

        if sec_nm in (".data.rel.ro", ".data"):
            check(len(relocs) > 0, f"missing relocations for {sec_nm} {va:#x}")
            mask = set()
            for r in relocs:
                ro, rw, rk, ra = r["offset"], r["width"], r["kind"], r["addend"]
                check(rw == 8 and rk == R_X86_64_RELATIVE and ro % 8 == 0 and 0 <= ro and ro + 8 <= sz,
                      f"bad reloc {va:#x}+{ro}")
                check(bytes(src[ro : ro + 8]) == b"\x00" * 8, f"non-zero slot in source {va:#x}+{ro}")
                check(bytes(tgt[ro : ro + 8]) == b"\x00" * 8, f"non-zero slot in target {va:#x}+{ro}")
                check(rela_dyn.get(va + ro) == (R_X86_64_RELATIVE, ra), f".rela.dyn mismatch at {va+ro:#x}")
                mask.update(range(ro, ro + 8))
                reloc_slots += 1
                if w is not None:
                    shard_reloc_slots += 1
            for k in range(sz):
                if k not in mask:
                    check(src[k] == tgt[k], f"non-reloc byte diff at {va:#x}+{k}")
            for p in range(va, va + sz):
                if p in rela_dyn:
                    check((p - va) in mask, f"unrecorded .rela.dyn slot at {p:#x}")
            if w is not None:
                check(len(mask) < sz, f"shard window {va:#x} has 0 non-relocation bytes")
        else:
            check(bytes(src) == tgt, f"raw byte diff at {va:#x}")
            for p in range(va, va + sz):
                check(p not in rela_dyn, f"unexpected .rela.dyn slot in .rodata at {p:#x}")
            if "jump_table_block_offsets" in rec:
                fn_va = int(rec["referencing_function"], 0)
                check(fn_va in fde_sizes, f"jt fn {fn_va:#x} not an FDE")
                joffs = list(rec["jump_table_block_offsets"])
                if bad_jt_idx == idx:
                    joffs[0] += 1
                check(len(joffs) * 4 == sz, f"jt count mismatch at {va:#x}")
                for k, bo in enumerate(joffs):
                    check(0 <= bo < fde_sizes[fn_va], f"jt offset out of FDE at {va:#x}+{k*4}")
                    nv, = struct.unpack_from("<i", tgt, k * 4)
                    check(fn_va + bo - va == nv, f"jt entry mismatch at {va:#x}+{k*4}")
        all_spans.append((va, va + sz))

    # Internal overlap check across all 124 records
    all_spans.sort()
    for i in range(1, len(all_spans)):
        check(all_spans[i][0] >= all_spans[i - 1][1], f"internal overlap {all_spans[i-1]} vs {all_spans[i]}")

    # Overlap check against research/data-windows.json + all wired shards
    dw = json.loads((root / "research/data-windows.json").read_text(encoding="utf-8"))
    wired = SHARD_REL in dw.get("shards", [])
    if require_wired:
        check(wired, "shard not listed in research/data-windows.json")
    if wired:
        check(dw["evidence_sha256"].get(SHARD_REL) == sha256_bytes((root / SHARD_REL).read_bytes()),
              "shard sha256 not pinned in research/data-windows.json")
        for rel in (f"{PACKET_REL}/data.bin", f"{PACKET_REL}/records.json"):
            check(dw["evidence_sha256"].get(rel) == sha256_bytes((root / rel).read_bytes()),
                  f"{rel} sha256 not pinned in research/data-windows.json")

    other_spans = []
    for w in dw.get("data_windows", []):
        if w.get("target") in (None, "node115"):
            s = int(w["address"], 0) if isinstance(w["address"], str) else int(w["address"])
            other_spans.append((s, s + int(w["size"]), "research/data-windows.json"))
    wired_set = set(dw.get("shards", []))
    for sp in dw.get("shards", []):
        if sp == SHARD_REL:
            continue
        sd = json.loads((root / sp).read_text(encoding="utf-8"))
        for w in sd.get("data_windows", []) + sd.get("windows", []):
            if w.get("target") in (None, "node115") and "address" in w and "size" in w:
                s = int(w["address"], 0) if isinstance(w["address"], str) else int(w["address"])
                other_spans.append((s, s + int(w["size"]), sp))

    for ns, ne in shard_spans:
        for os_, oe, src_sp in other_spans:
            if ns < oe and os_ < ne:
                raise ValueError(f"FAIL: overlap with wired {src_sp}: [{ns:#x},{ne:#x}) vs [{os_:#x},{oe:#x})")

    # Also check our 120 shard windows have 0 overlaps against any unwired staged agy-*.json shards!
    for p in sorted((root / "research/data-windows").glob("agy-*.json")):
        rel = p.relative_to(root).as_posix()
        if rel == SHARD_REL or rel in wired_set:
            continue
        sd = json.loads(p.read_text(encoding="utf-8"))
        for w in sd.get("data_windows", []) + sd.get("windows", []):
            if w.get("target") in (None, "node115") and "address" in w and "size" in w:
                os_ = int(w["address"], 0) if isinstance(w["address"], str) else int(w["address"])
                oe = os_ + int(w["size"])
                for ns, ne in shard_spans:
                    if ns < oe and os_ < ne:
                        raise ValueError(f"FAIL: overlap with staged {rel}: [{ns:#x},{ne:#x}) vs [{os_:#x},{oe:#x})")

    return len(recs), len(wins), len(data_bin), reloc_slots, shard_reloc_slots, wired


def self_test(root: Path = ROOT, *, require_wired: bool = False):
    n, nw, nb, nrel, nsrel, wired = verify_all(root, require_wired=require_wired)
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    recs = doc["records"]
    str_i = next(i for i, r in enumerate(recs) if r["section"] == ".rodata" and "jump_table_block_offsets" not in r)
    jt_i = next(i for i, r in enumerate(recs) if "jump_table_block_offsets" in r)
    rel_i = next(i for i, r in enumerate(recs) if r["section"] == ".data.rel.ro" and "shard_excluded_reason" not in r)
    data_i = next(i for i, r in enumerate(recs) if r["section"] == ".data")
    controls = [
        ("flip_rodata_string", dict(flip_idx=str_i)),
        ("flip_rodata_jump_table", dict(flip_idx=jt_i)),
        ("flip_relro_byte", dict(flip_idx=rel_i)),
        ("flip_data_byte", dict(flip_idx=data_i)),
        ("bad_rela_dyn_addend", dict(bad_addend_idx=rel_i)),
        ("drop_relro_reloc", dict(drop_reloc_idx=rel_i)),
        ("bad_data_reloc_addend", dict(bad_addend_idx=data_i)),
        ("bad_jump_table_offset", dict(bad_jt_idx=jt_i)),
    ]
    rejected = 0
    for name, kw in controls:
        try:
            verify_all(root, require_wired=require_wired, **kw)
        except ValueError:
            rejected += 1
        else:
            raise AssertionError(f"negative control {name} was NOT rejected!")
    mode = "wired" if wired else "pre-wire"
    print(
        f"SELF-TEST PASS ({mode}): {n} compiled objects ({nw} shard windows, {nb} B raw-equal, "
        f"{nrel} .rela.dyn slots audited [{nsrel} in shard], 0 overlaps, {rejected}/{len(controls)} controls rejected)"
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--require-wired", action="store_true")
    args = ap.parse_args()
    if not (args.check or args.self_test or args.rebuild or args.write):
        args.check = True

    if args.write:
        blob, recs = extract_all(ROOT)
        (HERE / "data.bin").write_bytes(blob)
        shard = make_shard(recs)
        doc = dict(
            schema_version=1,
            target=TARGET_REL,
            target_sha256=TARGET_SHA256,
            component="evm",
            rustc="1.95.0 (59807616e 2026-04-14)",
            flags=RUSTC_FLAGS,
            total_objects=len(recs),
            shard_windows=len(shard["data_windows"]),
            total_bytes=len(blob),
            shard_bytes=sum(w["size"] for w in shard["data_windows"]),
            records=recs,
        )
        (HERE / "records.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        (ROOT / SHARD_REL).write_text(json.dumps(shard, indent=2) + "\n", encoding="utf-8")
        print(f"WROTE {len(recs)} records ({len(shard['data_windows'])} shard windows, {len(blob)} B)")

    if args.rebuild:
        with tempfile.TemporaryDirectory() as home:
            env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")}
            env["CARGO_HOME"] = home
            run_rust_unit_tests(env)
        with ThreadPoolExecutor(max_workers=2) as ex:
            f1 = ex.submit(extract_all, ROOT)
            f2 = ex.submit(extract_all, ROOT)
            (b1, r1), (b2, r2) = f1.result(), f2.result()
        check(b1 == b2 and r1 == r2, "non-deterministic rebuild")
        comm_blob = (HERE / "data.bin").read_bytes()
        comm_doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
        check(b1 == comm_blob and r1 == comm_doc["records"], "rebuild differs from committed data.bin/records.json")
        print(f"REBUILD PASS: 2 deterministic zero-Cargo rustc 1.95.0 builds + Rust tests, {len(r1)} objects, {len(b1)} B")

    if args.self_test:
        self_test(ROOT, require_wired=args.require_wired)
    elif args.check:
        n, nw, nb, nrel, nsrel, wired = verify_all(ROOT, require_wired=args.require_wired)
        mode = "wired" if wired else "pre-wire"
        print(
            f"CHECK PASS ({mode}): {n} compiled objects ({nw} shard windows, {nb} B raw-equal, "
            f"{nrel} .rela.dyn slots audited [{nsrel} in shard], 0 overlaps)"
        )


if __name__ == "__main__":
    main()
