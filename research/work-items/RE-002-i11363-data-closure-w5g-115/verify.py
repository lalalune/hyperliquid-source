#!/usr/bin/env python3
"""RE-002 #11363 node #115: Wave 5 Track B Part 7 (`foundation` #3906 exclusive) data closure verifier (pure stdlib).

Static parsing only; never executes artifacts/node/115/hl-node.
Compiles clean `#![forbid(unsafe_code)]` Rust 1.95.0 probes (`src.rs` + `loc_unfold.rs`)
for `x86_64-unknown-linux-gnu` twice from scratch in isolated offline temporary directories
(proving pass A == pass B determinism) with zero Cargo, zero crates.io dependencies, and
zero target byte transplantation.

Usage:
  python3 -B verify.py --check               verify committed data.bin + records.json + shard
  python3 -B verify.py --self-test           --check plus 11 fail-closed negative controls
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
SHARD_REL = "research/data-windows/data-closure-w5g-115.json"
RECORDS_REL = "research/work-items/RE-002-i11363-data-closure-w5g-115/records.json"
DATA_BIN_REL = "research/work-items/RE-002-i11363-data-closure-w5g-115/data.bin"
R_X86_64_PC32 = 2
R_X86_64_RELATIVE = 8
SOURCE_KIND = (
    "rustc 1.95.0 compiled object from committed clean-room Wave 5g data probes "
    "(src.rs + loc_unfold.rs, dual clean offline builds); "
    "jump-table block offsets and relative lookup table targets verified against node #115; "
    ".data.rel.ro/.data slots zeroed with .rela.dyn R_X86_64_RELATIVE audit"
)
BOUNDARY_BASIS = (
    "Complete compiled input section placed by RIP-relative relocation of a "
    "foundation-exclusive binary-inventory function or pointer reached from one"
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
    ("loc_unfold", "loc_unfold.rs", "unfold.rs", "/home/ubuntu/hl/code_Mainnet/z_vendor/futures-util/src/stream", (71, 108, 21)),
]

DEFERRED_SUB_OBJECT_REFS = [
    {
        "address": 0x64F01B1,
        "section": ".data",
        "enclosing_object": "0x64f01b0..0x64f01c0",
        "owner_inventory": "RE-012-node115-node-runtime-binary-inventory/data.tsv",
        "reason": (
            "Byte +1 interior offset of 16-byte .data LazyLock [0x64f01b0, 0x64f01c0) whose "
            "base (0x64f01b0) and OnceState (0x64f01b8) belong to node-runtime (0x2aeaef0); "
            "deferred to Wave 5f to preserve strict interval disjointness."
        ),
    }
]

VT_CONFIG = [('vt1_d0_s0_a1', 32, (24,), 0, 1), ('vt1_d0_s16_a8', 32, (24,), 16, 8), ('vt1_d0_s8_a8', 32, (24,), 8, 8), ('vt1_d1_s160_a8', 32, (0, 24), 160, 8), ('vt1_d1_s224_a8', 32, (0, 24), 224, 8), ('vt1_d1_s2464_a8', 32, (0, 24), 2464, 8), ('vt1_d1_s24_a8', 32, (0, 24), 24, 8), ('vt1_d1_s32_a8', 32, (0, 24), 32, 8), ('vt1_d1_s336_a8', 32, (0, 24), 336, 8), ('vt1_d1_s40_a8', 32, (0, 24), 40, 8), ('vt1_d1_s552_a8', 32, (0, 24), 552, 8), ('vt1_d1_s6864_a8', 32, (0, 24), 6864, 8), ('vt1_d1_s8_a8', 32, (0, 24), 8, 8), ('vt2_d0_s8_a8', 40, (24, 32), 8, 8), ('vt2_d1_s32_a8', 40, (0, 24, 32), 32, 8), ('vt2_d1_s48_a8', 40, (0, 24, 32), 48, 8), ('vt3_d0_s0_a1', 48, (24, 32, 40), 0, 1), ('vt3_d0_s24_a8', 48, (24, 32, 40), 24, 8), ('vt3_d0_s8_a8', 48, (24, 32, 40), 8, 8), ('vt3_d1_s112_a8', 48, (0, 24, 32, 40), 112, 8), ('vt3_d1_s32_a8', 48, (0, 24, 32, 40), 32, 8), ('vt3_d1_s48_a8', 48, (0, 24, 32, 40), 48, 8)]

PTR_SHAPE_CONFIG = [('local_key', 8, (0,)), ('str_ptr_4', 32, (0, 8, 16, 24)), ('str_ptr_13', 104, (0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96)), ('fn_ptr_4', 32, (0, 8, 16, 24))]

SHARD_SPECS = [(105839840, 16, '.data', 'foundation', 'data_lazylock_16', '0x14c3b30', 'std::sync::LazyLock<u64> init=0x14c4770 (0x64efce0)', {'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 21776240}]}), (105839856, 16, '.data', 'foundation', 'data_lazylock_16', '0x15064f0', 'std::sync::LazyLock<u64> init=0x150bf10 covering 0x64efcf0 & 0x64efcf8 (0x64efcf0)', {'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 22069008}], 'covered_addresses': ['0x64efcf0', '0x64efcf8']}), (105839872, 72, '.data', 'foundation', 'data_named_lazy_72', '0x1506840', "named LazyLock 'log_state' (72 B, init=0x150c1e0, Once=3 at +64) (0x64efd00)", {'str_len': 9, 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 22069728}, {'offset': 8, 'width': 8, 'kind': 8, 'addend': 4610666}]}), (105840184, 16, '.data', 'foundation', 'data_lazylock_16', '0x150ad00', 'std::sync::LazyLock<u64> init=0x150c010 covering 0x64efe38 & 0x64efe40 (0x64efe38)', {'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 22069264}], 'covered_addresses': ['0x64efe38', '0x64efe40']}), (105840200, 72, '.data', 'foundation', 'data_named_lazy_72', '0x150b310', "named LazyLock 'crit_msg_n_occurrences' (72 B, init=0x1511b10, Once=3 at +64) covering 6 refs (0x64efe48)", {'str_len': 22, 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 22092560}, {'offset': 8, 'width': 8, 'kind': 8, 'addend': 4610843}], 'covered_addresses': ['0x64efe48', '0x64efe50', '0x64efe58', '0x64efe60', '0x64efe80', '0x64efe88']}), (105840312, 72, '.data', 'foundation', 'data_named_lazy_72', '0x150ad00', "named LazyLock 'crit_msg_state' (72 B, init=0x150c020, Once=3 at +64) covering 6 refs (0x64efeb8)", {'str_len': 14, 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 22069280}, {'offset': 8, 'width': 8, 'kind': 8, 'addend': 4610865}], 'covered_addresses': ['0x64efeb8', '0x64efec0', '0x64efec8', '0x64efed0', '0x64efef0', '0x64efef8']}), (105840880, 24, '.data', 'foundation', 'data_lazylock_24', '0x150ad00', 'std::sync::LazyLock<[u8; 16]> init=0x1567a40 covering 3 refs (0x64f00f0)', {'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 22444608}], 'covered_addresses': ['0x64f00f0', '0x64f00f8', '0x64f0100']}), (105841632, 24, '.data', 'foundation', 'data_callsite_24', '0x15d6730', 'tracing DefaultCallsite (24 B, meta=0x6401378, interest=0xff at +16) covering 0x64f03e0 & 0x64f03f0 (0x64f03e0)', {'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 104862584}], 'covered_addresses': ['0x64f03e0', '0x64f03f0']}), (105841656, 48, '.data', 'foundation', 'data_lazylock_48', '0x15ed290', 'std::sync::LazyLock<[u8; 40]> init=0x15d8730 (0x64f03f8)', {'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 22906672}]}), (105841704, 624, '.data', 'foundation', 'data_lazylock_624', '0x15ed290', 'std::sync::LazyLock<[u8; 616]> init=0x15d86b0 (0x64f0428)', {'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 22906544}]}), (105896704, 48, '.data', 'foundation', 'data_lazylock_48', '0x4524c20', 'std::sync::LazyLock<[u8; 40]> init=0x452bb30 covering 7 refs (0x64fdb00)', {'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 72530736}], 'covered_addresses': ['0x64fdb00', '0x64fdb01', '0x64fdb08', '0x64fdb10', '0x64fdb18', '0x64fdb20', '0x64fdb28']}), (104841184, 40, '.data.rel.ro', 'foundation', 'relro_vtable', '0x150ad00', 'dyn Trait vtable vt2_d0_s8_a8 (40 B, 2 reloc slots) (0x63fbfe0)', {'vtable_key': 'vt2_d0_s8_a8', 'relocs': [{'offset': 24, 'width': 8, 'kind': 8, 'addend': 22068864}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 22021536}]}), (104841248, 40, '.data.rel.ro', 'foundation', 'relro_vtable', '0x15064f0', 'dyn Trait vtable vt2_d0_s8_a8 (40 B, 2 reloc slots) (0x63fc020)', {'vtable_key': 'vt2_d0_s8_a8', 'relocs': [{'offset': 24, 'width': 8, 'kind': 8, 'addend': 22068688}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 22021696}]}), (104841288, 40, '.data.rel.ro', 'foundation', 'relro_vtable', '0x150ad00', 'dyn Trait vtable vt2_d0_s8_a8 (40 B, 2 reloc slots) (0x63fc048)', {'vtable_key': 'vt2_d0_s8_a8', 'relocs': [{'offset': 24, 'width': 8, 'kind': 8, 'addend': 22068912}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 22021760}]}), (104841504, 16, '.data.rel.ro', 'foundation', 'relro_str_slice', '0x1505f90', "&'static str fat pointer '.lz4' len=4 (0x63fc120)", {'str_len': 4, 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4562564}]}), (104847064, 40, '.data.rel.ro', 'foundation', 'relro_vtable', '0x1534810', 'dyn Trait vtable vt2_d0_s8_a8 (40 B, 2 reloc slots) (0x63fd6d8)', {'vtable_key': 'vt2_d0_s8_a8', 'relocs': [{'offset': 24, 'width': 8, 'kind': 8, 'addend': 22245232}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 22233056}]}), (104848040, 40, '.data.rel.ro', 'foundation', 'relro_vtable', '0x1546aa0', 'dyn Trait vtable vt2_d0_s8_a8 (40 B, 2 reloc slots) (0x63fdaa8)', {'vtable_key': 'vt2_d0_s8_a8', 'relocs': [{'offset': 24, 'width': 8, 'kind': 8, 'addend': 22335456}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 22298272}]}), (104848568, 16, '.data.rel.ro', 'foundation', 'relro_str_slice', '0x1549610', "&'static str fat pointer 'validator-publisher' len=19 (0x63fdcb8)", {'str_len': 19, 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4615747}]}), (104850872, 48, '.data.rel.ro', 'foundation', 'relro_vtable', '0x1564b30', 'dyn Trait vtable vt3_d0_s0_a1 (48 B, 3 reloc slots) (0x63fe5b8)', {'vtable_key': 'vt3_d0_s0_a1', 'relocs': [{'offset': 24, 'width': 8, 'kind': 8, 'addend': 22448192}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 22434656}, {'offset': 40, 'width': 8, 'kind': 8, 'addend': 22434656}]}), (104851552, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x1567ad0', 'dyn Trait vtable vt1_d0_s0_a1 (32 B, 1 reloc slots) (0x63fe860)', {'vtable_key': 'vt1_d0_s0_a1', 'relocs': [{'offset': 24, 'width': 8, 'kind': 8, 'addend': 22397968}]}), (104853136, 16, '.data.rel.ro', 'foundation', 'relro_str_slice', '0x1596860', "&'static str fat pointer 'struct BugAlertAck with 2 elements' len=34 (0x63fee90)", {'str_len': 34, 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4620472}]}), (104853240, 16, '.data.rel.ro', 'foundation', 'relro_str_slice', '0x1573090', "&'static str fat pointer 'struct SignedIndexedUpload with 3 elements' len=42 (0x63feef8)", {'str_len': 42, 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4620824}]}), (104853816, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x158cdc0', 'dyn Trait vtable vt1_d1_s8_a8 (32 B, 2 reloc slots) (0x63ff138)', {'vtable_key': 'vt1_d1_s8_a8', 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 22588144}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 96815568}]}), (104853912, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x158cdc0', 'dyn Trait vtable vt1_d1_s40_a8 (32 B, 2 reloc slots) (0x63ff198)', {'vtable_key': 'vt1_d1_s40_a8', 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 22585824}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 74825440}]}), (104853944, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x158cdc0', 'dyn Trait vtable vt1_d1_s8_a8 (32 B, 2 reloc slots) (0x63ff1b8)', {'vtable_key': 'vt1_d1_s8_a8', 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 22585648}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 21327936}]}), (104854160, 32, '.data.rel.ro', 'foundation', 'relro_empty_table', '0x158cdc0', 'hashbrown empty RawTable covering 0x63ff290 & 0x63ff2a0 (0x63ff290)', {'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4522320}], 'covered_addresses': ['0x63ff290', '0x63ff2a0']}), (104854928, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x1596860', 'dyn Trait vtable vt1_d0_s0_a1 (32 B, 1 reloc slots) (0x63ff590)', {'vtable_key': 'vt1_d0_s0_a1', 'relocs': [{'offset': 24, 'width': 8, 'kind': 8, 'addend': 22022656}]}), (104855864, 40, '.data.rel.ro', 'foundation', 'relro_vtable', '0x15a6680', 'dyn Trait vtable vt2_d0_s8_a8 (40 B, 2 reloc slots) (0x63ff938)', {'vtable_key': 'vt2_d0_s8_a8', 'relocs': [{'offset': 24, 'width': 8, 'kind': 8, 'addend': 22710176}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 22674928}]}), (104856440, 40, '.data.rel.ro', 'foundation', 'relro_vtable', '0x15a3b90', 'dyn Trait vtable vt2_d0_s8_a8 (40 B, 2 reloc slots) (0x63ffb78)', {'vtable_key': 'vt2_d0_s8_a8', 'relocs': [{'offset': 24, 'width': 8, 'kind': 8, 'addend': 22759456}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 22759904}]}), (104856528, 40, '.data.rel.ro', 'foundation', 'relro_vtable', '0x15a3b90', 'dyn Trait vtable vt2_d1_s48_a8 (40 B, 3 reloc slots) (0x63ffbd0)', {'vtable_key': 'vt2_d1_s48_a8', 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 22726528}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 74686240}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 74686720}]}), (104856568, 48, '.data.rel.ro', 'foundation', 'relro_vtable', '0x15a3b90', 'dyn Trait vtable vt3_d1_s48_a8 (48 B, 4 reloc slots) (0x63ffbf8)', {'vtable_key': 'vt3_d1_s48_a8', 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 22726784}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 74741600}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 74741872}, {'offset': 40, 'width': 8, 'kind': 8, 'addend': 22759648}]}), (104856616, 48, '.data.rel.ro', 'foundation', 'relro_vtable', '0x15a3b90', 'dyn Trait vtable vt3_d1_s32_a8 (48 B, 4 reloc slots) (0x63ffc28)', {'vtable_key': 'vt3_d1_s32_a8', 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 22730272}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 22760704}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 74781488}, {'offset': 40, 'width': 8, 'kind': 8, 'addend': 74781472}]}), (104856688, 48, '.data.rel.ro', 'foundation', 'relro_vtable', '0x15a3b90', 'dyn Trait vtable vt3_d1_s112_a8 (48 B, 4 reloc slots) (0x63ffc70)', {'vtable_key': 'vt3_d1_s112_a8', 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 22728160}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 74764896}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 74765504}, {'offset': 40, 'width': 8, 'kind': 8, 'addend': 22760688}]}), (104856760, 48, '.data.rel.ro', 'foundation', 'relro_vtable', '0x15a3b90', 'dyn Trait vtable vt3_d0_s8_a8 (48 B, 3 reloc slots) (0x63ffcb8)', {'vtable_key': 'vt3_d0_s8_a8', 'relocs': [{'offset': 24, 'width': 8, 'kind': 8, 'addend': 22664480}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 22670560}, {'offset': 40, 'width': 8, 'kind': 8, 'addend': 22670544}]}), (104856808, 40, '.data.rel.ro', 'foundation', 'relro_vtable', '0x15a3b90', 'dyn Trait vtable vt2_d1_s32_a8 (40 B, 3 reloc slots) (0x63ffce8)', {'vtable_key': 'vt2_d1_s32_a8', 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 22711408}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 22670016}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 74688320}]}), (104856992, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x15a6680', 'dyn Trait vtable vt1_d1_s8_a8 (32 B, 2 reloc slots) (0x63ffda0)', {'vtable_key': 'vt1_d1_s8_a8', 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 22723168}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 96815568}]}), (104857056, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x15a3b90', 'dyn Trait vtable vt1_d1_s8_a8 (32 B, 2 reloc slots) (0x63ffde0)', {'vtable_key': 'vt1_d1_s8_a8', 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 22720800}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 21327936}]}), (104857088, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x15a3b90', 'dyn Trait vtable vt1_d1_s24_a8 (32 B, 2 reloc slots) (0x63ffe00)', {'vtable_key': 'vt1_d1_s24_a8', 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 22725744}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 22758432}]}), (104857184, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x15a6510', 'dyn Trait vtable vt1_d0_s0_a1 (32 B, 1 reloc slots) (0x63ffe60)', {'vtable_key': 'vt1_d0_s0_a1', 'relocs': [{'offset': 24, 'width': 8, 'kind': 8, 'addend': 22734256}]}), (104862440, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x15d6230', 'dyn Trait vtable vt1_d1_s160_a8 (32 B, 2 reloc slots) (0x64012e8)', {'vtable_key': 'vt1_d1_s160_a8', 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 22938800}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 22895360}]}), (104862520, 16, '.data.rel.ro', 'foundation', 'relro_str_slice', '0x15d6730', "pointer-reached &'static str fat pointer 'discriminant' len=12 from tracing::Metadata 0x6401378 (0x6401338)", {'str_len': 12, 'pointer_reached': True, 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4627470}]}), (104862536, 48, '.data.rel.ro', 'foundation', 'relro_vtable', '0x15d6730', 'pointer-reached dyn Callsite vtable vt3_d0_s24_a8 (48 B, 3 reloc slots) from tracing::Metadata 0x6401378 (0x6401348)', {'vtable_key': 'vt3_d0_s24_a8', 'pointer_reached': True, 'relocs': [{'offset': 24, 'width': 8, 'kind': 8, 'addend': 97518304}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 22973920}, {'offset': 40, 'width': 8, 'kind': 8, 'addend': 22880832}]}), (104862584, 120, '.data.rel.ro', 'foundation', 'relro_tracing_meta_120', '0x15d6730', "pointer-reached tracing::Metadata 'tokio_spawn_forever' (base/src/lu.rs:247, 120 B, 7 reloc slots) from DefaultCallsite 0x64f03e0 (0x6401378)", {'pointer_reached': True, 'relocs': [{'offset': 16, 'width': 8, 'kind': 8, 'addend': 4627451}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 4558368}, {'offset': 48, 'width': 8, 'kind': 8, 'addend': 104862520}, {'offset': 64, 'width': 8, 'kind': 8, 'addend': 105841632}, {'offset': 72, 'width': 8, 'kind': 8, 'addend': 104862536}, {'offset': 80, 'width': 8, 'kind': 8, 'addend': 4558368}, {'offset': 96, 'width': 8, 'kind': 8, 'addend': 4627482}]}), (104862704, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x15d6730', 'dyn Trait vtable vt1_d1_s32_a8 (32 B, 2 reloc slots) (0x64013f0)', {'vtable_key': 'vt1_d1_s32_a8', 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 22939456}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 22906160}]}), (104862760, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x15d6730', 'dyn Trait vtable vt1_d0_s16_a8 (32 B, 1 reloc slots) (0x6401428)', {'vtable_key': 'vt1_d0_s16_a8', 'relocs': [{'offset': 24, 'width': 8, 'kind': 8, 'addend': 22809536}]}), (104864952, 40, '.data.rel.ro', 'foundation', 'relro_vtable', '0x15ed290', 'dyn Trait vtable vt2_d0_s8_a8 (40 B, 2 reloc slots) (0x6401cb8)', {'vtable_key': 'vt2_d0_s8_a8', 'relocs': [{'offset': 24, 'width': 8, 'kind': 8, 'addend': 22993904}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 22979136}]}), (104865016, 40, '.data.rel.ro', 'foundation', 'relro_vtable', '0x15ed290', 'dyn Trait vtable vt2_d0_s8_a8 (40 B, 2 reloc slots) (0x6401cf8)', {'vtable_key': 'vt2_d0_s8_a8', 'relocs': [{'offset': 24, 'width': 8, 'kind': 8, 'addend': 22993808}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 22979040}]}), (104865376, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x15ec360', 'dyn Trait vtable vt1_d1_s24_a8 (32 B, 2 reloc slots) (0x6401e60)', {'vtable_key': 'vt1_d1_s24_a8', 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 23018432}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 22975648}]}), (105023592, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x20e9bd0', 'dyn Trait vtable vt1_d0_s0_a1 (32 B, 1 reloc slots) (0x6428868)', {'vtable_key': 'vt1_d0_s0_a1', 'relocs': [{'offset': 24, 'width': 8, 'kind': 8, 'addend': 37882688}]}), (105067104, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x2e36d80', 'dyn Trait vtable vt1_d0_s8_a8 (32 B, 1 reloc slots) (0x6433260)', {'vtable_key': 'vt1_d0_s8_a8', 'relocs': [{'offset': 24, 'width': 8, 'kind': 8, 'addend': 38434784}]}), (105148944, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x2a90fe0', 'dyn Trait vtable vt1_d1_s2464_a8 (32 B, 2 reloc slots) (0x6447210)', {'vtable_key': 'vt1_d1_s2464_a8', 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 44669104}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 45064512}]}), (105149008, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x2a910c0', 'dyn Trait vtable vt1_d1_s6864_a8 (32 B, 2 reloc slots) (0x6447250)', {'vtable_key': 'vt1_d1_s6864_a8', 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 44692640}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 45053936}]}), (105183208, 24, '.data.rel.ro', 'foundation', 'relro_loc', '0x2cf08b0', 'core::panic::Location futures-util/src/stream/unfold.rs:108:21 (0x644f7e8)', {'loc_key': 'loc_unfold', 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4519467}]}), (105317464, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x39e6e40', 'dyn Trait vtable vt1_d0_s0_a1 (32 B, 1 reloc slots) (0x6470458)', {'vtable_key': 'vt1_d0_s0_a1', 'relocs': [{'offset': 24, 'width': 8, 'kind': 8, 'addend': 57463920}]}), (105477160, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x4780990', 'dyn Trait vtable vt1_d1_s336_a8 (32 B, 2 reloc slots) (0x6497428)', {'vtable_key': 'vt1_d1_s336_a8', 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 74976032}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 74979456}]}), (105477784, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x47833c0', 'dyn Trait vtable vt1_d1_s336_a8 (32 B, 2 reloc slots) (0x6497698)', {'vtable_key': 'vt1_d1_s336_a8', 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 74987120}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 74993296}]}), (105499792, 16, '.data.rel.ro', 'foundation', 'relro_str_slice', '0x4da7e20', "&'static str fat pointer 'l1' len=2 (0x649cc90)", {'str_len': 2, 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 9532133}]}), (105499808, 16, '.data.rel.ro', 'foundation', 'relro_str_slice', '0x4da5d60', "&'static str fat pointer 'begin_block' len=11 (0x649cca0)", {'str_len': 11, 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 9532135}]}), (105518864, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x4e04910', 'dyn Trait vtable vt1_d0_s8_a8 (32 B, 1 reloc slots) (0x64a1710)', {'vtable_key': 'vt1_d0_s8_a8', 'relocs': [{'offset': 24, 'width': 8, 'kind': 8, 'addend': 87903840}]}), (105565520, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x56ee820', 'dyn Trait vtable vt1_d0_s0_a1 (32 B, 1 reloc slots) (0x64acd50)', {'vtable_key': 'vt1_d0_s0_a1', 'relocs': [{'offset': 24, 'width': 8, 'kind': 8, 'addend': 87909552}]}), (105614872, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x5a79380', 'dyn Trait vtable vt1_d1_s224_a8 (32 B, 2 reloc slots) (0x64b8e18)', {'vtable_key': 'vt1_d1_s224_a8', 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 94620000}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 94868640}]}), (105615024, 32, '.data.rel.ro', 'foundation', 'relro_vtable', '0x5a7b160', 'dyn Trait vtable vt1_d1_s552_a8 (32 B, 2 reloc slots) (0x64b8eb0)', {'vtable_key': 'vt1_d1_s552_a8', 'relocs': [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 94752016}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 94876352}]}), (4519467, 72, '.rodata', 'foundation', 'rodata_loc_unfold', '0x2cf08b0', "pointer-reached string literal '/home/ubuntu/hl/code_Mainnet/z_vendor/fu...' (0x44f62b)", {'needle': b'/home/ubuntu/hl/code_Mainnet/z_vendor/futures-util/src/stream/unfold.rs\x00', 'pointer_reached': True}), (4526896, 16, '.rodata', 'foundation', 'rodata_lit', '0x2a91280', "string literal 'async_wait_inner' (0x451330)", {'needle': b'async_wait_inner'}), (4527456, 16, '.rodata', 'foundation', 'rodata_lit', '0x15ed290', "SIMD 16-byte string comparison mask b'observer\\x00..' (0x451560)", {'needle': b'observer\x00\x00\x00\x00\x00\x00\x00\x00'}), (4529952, 16, '.rodata', 'foundation', 'rodata_lit', '0x1508b00', "SIMD 16-byte splat mask [b':'; 16] (0x451f20)", {'needle': b'::::::::::::::::'}), (4529984, 16, '.rodata', 'foundation', 'rodata_lit', '0x154afa0', "string literal 'WebSandboxPublic' (0x451f40)", {'needle': b'WebSandboxPublic'}), (4530000, 16, '.rodata', 'foundation', 'rodata_lit', '0x158cdc0', 'f64 pair [4.0, 8.0] constant (0x451f50)', {'needle': b'\x00\x00\x00\x00\x00\x00\x10@\x00\x00\x00\x00\x00\x00 @'}), (4531824, 16, '.rodata', 'foundation', 'rodata_lit', '0x1508b00', "SIMD 16-byte mask b'////////\\x00..' (0x452670)", {'needle': b'////////\x00\x00\x00\x00\x00\x00\x00\x00'}), (4532704, 16, '.rodata', 'foundation', 'rodata_lit', '0x158cdc0', 'f64 pair [1.0, 2.0] constant (0x4529e0)', {'needle': b'\x00\x00\x00\x00\x00\x00\xf0?\x00\x00\x00\x00\x00\x00\x00@'}), (4545008, 16, '.rodata', 'foundation', 'rodata_lit', '0x1508b00', "SIMD 16-byte mask b'::::::::\\x00..' (0x4559f0)", {'needle': b'::::::::\x00\x00\x00\x00\x00\x00\x00\x00'}), (4546528, 16, '.rodata', 'foundation', 'rodata_lit', '0x15ed290', "string literal 'tokio_scheduled_' (0x455fe0)", {'needle': b'tokio_scheduled_'}), (4554656, 32, '.rodata', 'foundation', 'rodata_lit', '0x154afa0', "string literal 's://api.hyperliquid-testnet.xyz/' covering 2 refs (0x457fa0)", {'needle': b's://api.hyperliquid-testnet.xyz/', 'covered_addresses': ['0x457fa0', '0x457fb0']}), (4554688, 32, '.rodata', 'foundation', 'rodata_lit', '0x15516c0', '[usize; 4] string length table [5, 4, 4, 5] for Level Debug (0x457fc0)', {'needle': b'\x05\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x05\x00\x00\x00\x00\x00\x00\x00'}), (4558368, 8, '.rodata', 'foundation', 'rodata_lit', '0x15d6730', "pointer-reached string literal 'base::lu' (0x458e20)", {'needle': b'base::lu', 'pointer_reached': True}), (4560136, 8, '.rodata', 'foundation', 'rodata_lit', '0x15ed290', 'f64 constant 1e-9 (0x3e112e0be826d695) (0x459508)', {'needle': b'\x95\xd6&\xe8\x0b.\x11>'}), (4560840, 8, '.rodata', 'foundation', 'rodata_lit', '0x50e0970', "string literal 'Snapshot' (0x4597c8)", {'needle': b'Snapshot'}), (4561736, 8, '.rodata', 'foundation', 'rodata_lit', '0x1534270', "pointer-reached string literal 'NetUtils' from relative lookup table 0x466bf8 (0x459b48)", {'needle': b'NetUtils', 'pointer_reached': True}), (4561856, 8, '.rodata', 'foundation', 'rodata_lit', '0x1534270', "pointer-reached string literal 'PeriBase' from relative lookup table 0x466bf8 (0x459bc0)", {'needle': b'PeriBase', 'pointer_reached': True}), (4562484, 4, '.rodata', 'foundation', 'rodata_lit', '0x1534810', "string literal 'warn' (0x459e34)", {'needle': b'warn'}), (4562512, 4, '.rodata', 'foundation', 'rodata_lit', '0x15516c0', "pointer-reached string literal 'Warn' from relative lookup table 0x467448 (0x459e50)", {'needle': b'Warn', 'pointer_reached': True}), (4563076, 4, '.rodata', 'foundation', 'rodata_lit', '0x1534270', "pointer-reached string literal 'Node' from relative lookup table 0x466bf8 (0x45a084)", {'needle': b'Node', 'pointer_reached': True}), (4563080, 4, '.rodata', 'foundation', 'rodata_lit', '0x156f110', "string literal 'Test' (0x45a088)", {'needle': b'Test'}), (4563244, 4, '.rodata', 'foundation', 'rodata_lit', '0x15a3b90', "pointer-reached string literal 'live' (0x45a12c)", {'needle': b'live', 'pointer_reached': True}), (4563356, 4, '.rodata', 'foundation', 'rodata_lit', '0x15516c0', "pointer-reached string literal 'Info' from relative lookup table 0x467448 (0x45a19c)", {'needle': b'Info', 'pointer_reached': True}), (4563388, 4, '.rodata', 'foundation', 'rodata_lit', '0x1505f90', "string literal '--rm' (0x45a1bc)", {'needle': b'--rm'}), (4563468, 4, '.rodata', 'foundation', 'rodata_lit', '0x50e0970', "string literal 'Diff' (0x45a20c)", {'needle': b'Diff'}), (4606352, 18, '.rodata', 'foundation', 'rodata_lit', '0x14c4770', "string literal 'LINER_FLUSH_PERIOD' (0x464990)", {'needle': b'LINER_FLUSH_PERIOD'}), (4609796, 16, '.rodata', 'foundation', 'jump_table', '0x150ad00', 'LLVM 4-entry relative switch jump table for 0x150ad00 (0x465704)', {'classes': (0, 1, 2, 3), 'block_offsets': [1289, 81, 124, 183]}), (4610584, 24, '.rodata', 'foundation', 'rodata_lit', '0x1505de0', '[f64; 3] retry backoff constants [1.0, 5.0, 30.0] (0x465a18)', {'needle': b'\x00\x00\x00\x00\x00\x00\xf0?\x00\x00\x00\x00\x00\x00\x14@\x00\x00\x00\x00\x00\x00>@'}), (4610608, 9, '.rodata', 'foundation', 'rodata_lit', '0x1505de0', "string literal 'copy_file' (0x465a30)", {'needle': b'copy_file'}), (4610666, 9, '.rodata', 'foundation', 'rodata_lit', '0x1506840', "pointer-reached string literal 'log_state' (0x465a6a)", {'needle': b'log_state', 'pointer_reached': True}), (4610843, 22, '.rodata', 'foundation', 'rodata_lit', '0x150b310', "pointer-reached string literal 'crit_msg_n_occurrences' (0x465b1b)", {'needle': b'crit_msg_n_occurrences', 'pointer_reached': True}), (4610865, 14, '.rodata', 'foundation', 'rodata_lit', '0x150b310', "pointer-reached string literal 'crit_msg_state' (0x465b31)", {'needle': b'crit_msg_state', 'pointer_reached': True}), (4610940, 20, '.rodata', 'foundation', 'rodata_lit', '0x150c020', "string literal 'N/A (non-production)' (0x465b7c)", {'needle': b'N/A (non-production)'}), (4610960, 35, '.rodata', 'foundation', 'rodata_lit', '0x150ad00', "string literal 'crit msg initialization not applied' (0x465b90)", {'needle': b'crit msg initialization not applied'}), (4611128, 15, '.rodata', 'foundation', 'rodata_lit', '0x150d640', "string literal 'invalid Address' (0x465c38)", {'needle': b'invalid Address'}), (4611143, 48, '.rodata', 'foundation', 'rodata_lit', '0x150d640', "string literal 'leading characters of Address string must be...' (0x465c47)", {'needle': b"leading characters of Address string must be '0'"}), (4611191, 30, '.rodata', 'foundation', 'rodata_lit', '0x150d640', "string literal 'string too short to be Address' (0x465c77)", {'needle': b'string too short to be Address'}), (4614671, 5, '.rodata', 'foundation', 'rodata_lit', '0x1534810', "string literal 'error' (0x466a0f)", {'needle': b'error'}), (4614698, 28, '.rodata', 'foundation', 'rodata_lit', '0x1534ed0', "string literal 'monitor disk and api_secrets' (0x466a2a)", {'needle': b'monitor disk and api_secrets'}), (4614726, 26, '.rodata', 'foundation', 'rodata_lit', '0x1534ff0', "string literal '--restart-style LoopParent' (0x466a46)", {'needle': b'--restart-style LoopParent'}), (4614752, 60, '.rodata', 'foundation', 'rodata_lit', '0x1534ff0', 'string literal \'assertion failed: cmd.contains("--restart-st...\' (0x466a60)', {'needle': b'assertion failed: cmd.contains("--restart-style LoopParent")'}), (4614812, 10, '.rodata', 'foundation', 'rodata_lit', '0x1534ff0', "string literal 'LoopParent' (0x466a9c)", {'needle': b'LoopParent'}), (4614822, 1, '.rodata', 'foundation', 'rodata_lit', '0x1534ff0', "string literal ' ' (0x466aa6)", {'needle': b' '}), (4614912, 5, '.rodata', 'foundation', 'rodata_lit', '0x1534270', "pointer-reached string literal 'Infra' from relative lookup table 0x466bf8 (0x466b00)", {'needle': b'Infra', 'pointer_reached': True}), (4614917, 5, '.rodata', 'foundation', 'rodata_lit', '0x1534270', "pointer-reached string literal 'Nexus' from relative lookup table 0x466bf8 (0x466b05)", {'needle': b'Nexus', 'pointer_reached': True}), (4614922, 5, '.rodata', 'foundation', 'rodata_lit', '0x1534270', "pointer-reached string literal 'Trade' from relative lookup table 0x466bf8 (0x466b0a)", {'needle': b'Trade', 'pointer_reached': True}), (4614927, 2, '.rodata', 'foundation', 'rodata_lit', '0x1534270', "pointer-reached string literal 'Nn' from relative lookup table 0x466bf8 (0x466b0f)", {'needle': b'Nn', 'pointer_reached': True}), (4614929, 2, '.rodata', 'foundation', 'rodata_lit', '0x1534270', "pointer-reached string literal 'L1' from relative lookup table 0x466bf8 (0x466b11)", {'needle': b'L1', 'pointer_reached': True}), (4614931, 10, '.rodata', 'foundation', 'rodata_lit', '0x1534270', "pointer-reached string literal 'Peripheral' from relative lookup table 0x466bf8 (0x466b13)", {'needle': b'Peripheral', 'pointer_reached': True}), (4614941, 2, '.rodata', 'foundation', 'rodata_lit', '0x1534270', "pointer-reached string literal 'Db' from relative lookup table 0x466bf8 (0x466b1d)", {'needle': b'Db', 'pointer_reached': True}), (4614943, 6, '.rodata', 'foundation', 'rodata_lit', '0x1534270', "pointer-reached string literal 'EvmRpc' from relative lookup table 0x466bf8 (0x466b1f)", {'needle': b'EvmRpc', 'pointer_reached': True}), (4614983, 9, '.rodata', 'foundation', 'rodata_lit', '0x15a3b90', "pointer-reached string literal 'peri_base' (0x466b47)", {'needle': b'peri_base', 'pointer_reached': True}), (4614992, 5, '.rodata', 'foundation', 'rodata_lit', '0x15a3b90', "pointer-reached string literal 'infra' (0x466b50)", {'needle': b'infra', 'pointer_reached': True}), (4614997, 5, '.rodata', 'foundation', 'rodata_lit', '0x15a3b90', "pointer-reached string literal 'nexus' (0x466b55)", {'needle': b'nexus', 'pointer_reached': True}), (4615002, 5, '.rodata', 'foundation', 'rodata_lit', '0x15a3b90', "pointer-reached string literal 'trade' (0x466b5a)", {'needle': b'trade', 'pointer_reached': True}), (4615007, 2, '.rodata', 'foundation', 'rodata_lit', '0x15a3b90', "pointer-reached string literal 'nn' (0x466b5f)", {'needle': b'nn', 'pointer_reached': True}), (4615009, 2, '.rodata', 'foundation', 'rodata_lit', '0x15a3b90', "pointer-reached string literal 'l1' (0x466b61)", {'needle': b'l1', 'pointer_reached': True}), (4615011, 10, '.rodata', 'foundation', 'rodata_lit', '0x15a3b90', "pointer-reached string literal 'peripheral' (0x466b63)", {'needle': b'peripheral', 'pointer_reached': True}), (4615021, 9, '.rodata', 'foundation', 'rodata_lit', '0x15a3b90', "pointer-reached string literal 'net_utils' (0x466b6d)", {'needle': b'net_utils', 'pointer_reached': True}), (4615030, 2, '.rodata', 'foundation', 'rodata_lit', '0x15a3b90', "pointer-reached string literal 'db' (0x466b76)", {'needle': b'db', 'pointer_reached': True}), (4615032, 7, '.rodata', 'foundation', 'rodata_lit', '0x15a3b90', "pointer-reached string literal 'evm_rpc' (0x466b78)", {'needle': b'evm_rpc', 'pointer_reached': True}), (4615056, 104, '.rodata', 'foundation', 'rodata_lit', '0x1534270', '[usize; 13] string length table for Crate Debug paired with 0x466bf8 (0x466b90)', {'needle': b'\x04\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x05\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x05\x00\x00\x00\x00\x00\x00\x00\x05\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\n\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x06\x00\x00\x00\x00\x00\x00\x00'}), (4615160, 52, '.rodata', 'foundation', 'rel_lookup_table', '0x1534270', 'LLVM 13-entry relative lookup table for 0x1534270 (0x466bf8)', {'strings': ('Base', 'PeriBase', 'Infra', 'Live', 'Nexus', 'Trade', 'Nn', 'L1', 'Node', 'Peripheral', 'NetUtils', 'Db', 'EvmRpc'), 'targets': [4563352, 4561856, 4614912, 4563284, 4614917, 4614922, 4614927, 4614929, 4563076, 4614931, 4561736, 4614941, 4614943]}), (4615440, 24, '.rodata', 'foundation', 'jump_table', '0x154afa0', 'LLVM 6-entry relative switch jump table for 0x154afa0 (0x466d10)', {'classes': (0, 1, 2, 3, 4, 5), 'block_offsets': [51, 709, 179, 418, 119, 771]}), (4615580, 11, '.rodata', 'foundation', 'rodata_lit', '0x1546700', "string literal 'daily_liner' (0x466d9c)", {'needle': b'daily_liner'}), (4615747, 19, '.rodata', 'foundation', 'rodata_lit', '0x1549610', "pointer-reached string literal 'validator-publisher' (0x466e43)", {'needle': b'validator-publisher', 'pointer_reached': True}), (4616081, 24, '.rodata', 'foundation', 'rodata_lit', '0x154afa0', "string literal 's://api.hyperliquid.xyz/' (0x466f91)", {'needle': b's://api.hyperliquid.xyz/'}), (4616105, 10, '.rodata', 'foundation', 'rodata_lit', '0x154afa0', "string literal 'WebSandbox' (0x466fa9)", {'needle': b'WebSandbox'}), (4616115, 18, '.rodata', 'foundation', 'rodata_lit', '0x154afa0', "string literal '://localhost:3001/' (0x466fb3)", {'needle': b'://localhost:3001/'}), (4616306, 5, '.rodata', 'foundation', 'rodata_lit', '0x15516c0', "pointer-reached string literal 'Error' from relative lookup table 0x467448 (0x467072)", {'needle': b'Error', 'pointer_reached': True}), (4616311, 5, '.rodata', 'foundation', 'rodata_lit', '0x15516c0', "pointer-reached string literal 'Debug' from relative lookup table 0x467448 (0x467077)", {'needle': b'Debug', 'pointer_reached': True}), (4616580, 22, '.rodata', 'foundation', 'rodata_lit', '0x1544470', "string literal 'ExpectedPhraseNotFound' (0x467184)", {'needle': b'ExpectedPhraseNotFound'}), (4616602, 21, '.rodata', 'foundation', 'rodata_lit', '0x1544470', "string literal 'UnexpectedPhraseFound' (0x46719a)", {'needle': b'UnexpectedPhraseFound'}), (4617288, 16, '.rodata', 'foundation', 'rel_lookup_table', '0x15516c0', 'LLVM 4-entry relative lookup table for 0x15516c0 (0x467448)', {'strings': ('Error', 'Warn', 'Info', 'Debug'), 'targets': [4616306, 4562512, 4563356, 4616311]}), (4618013, 5, '.rodata', 'foundation', 'rodata_lit', '0x1564870', "string literal 'debug' (0x46771d)", {'needle': b'debug'}), (4618018, 7, '.rodata', 'foundation', 'rodata_lit', '0x1564870', "string literal 'release' (0x467722)", {'needle': b'release'}), (4618025, 10, '.rodata', 'foundation', 'rodata_lit', '0x155f8d0', "string literal 'run-client' (0x467729)", {'needle': b'run-client'}), (4618106, 30, '.rodata', 'foundation', 'rodata_lit', '0x1562670', 'string literal "hostname -I | awk \'{print $1}\'" covering 2 refs (0x46777a)', {'needle': b"hostname -I | awk '{print $1}'", 'covered_addresses': ['0x46777a', '0x467788']}), (4618136, 11, '.rodata', 'foundation', 'rodata_lit', '0x1562670', "string literal 'ifconfig.me' (0x467798)", {'needle': b'ifconfig.me'}), (4618147, 13, '.rodata', 'foundation', 'rodata_lit', '0x1562670', "string literal 'api.ipify.org' (0x4677a3)", {'needle': b'api.ipify.org'}), (4618160, 13, '.rodata', 'foundation', 'rodata_lit', '0x1562670', "string literal 'icanhazip.com' (0x4677b0)", {'needle': b'icanhazip.com'}), (4618173, 36, '.rodata', 'foundation', 'rodata_lit', '0x1562670', "string literal 'falling back to last known public ip' (0x4677bd)", {'needle': b'falling back to last known public ip'}), (4618232, 21, '.rodata', 'foundation', 'rodata_lit', '0x1564b30', "string literal '--running-from-script' (0x4677f8)", {'needle': b'--running-from-script'}), (4618253, 22, '.rodata', 'foundation', 'rodata_lit', '0x1565460', "string literal 'ren restart file error' (0x46780d)", {'needle': b'ren restart file error'}), (4618275, 37, '.rodata', 'foundation', 'rodata_lit', '0x1565f40', "string literal 'assertion failed: cmd.child.is_none()' (0x467823)", {'needle': b'assertion failed: cmd.child.is_none()'}), (4618330, 22, '.rodata', 'foundation', 'rodata_lit', '0x1562670', "string literal '%Y-%m-%dT%H:%M:%S%.3fZ' (0x46785a)", {'needle': b'%Y-%m-%dT%H:%M:%S%.3fZ'}), (4618661, 5, '.rodata', 'foundation', 'rodata_lit', '0x156f110', "string literal 'Debug' (0x4679a5)", {'needle': b'Debug'}), (4618666, 7, '.rodata', 'foundation', 'rodata_lit', '0x156f110', "string literal 'Release' (0x4679aa)", {'needle': b'Release'}), (4618673, 5, '.rodata', 'foundation', 'rodata_lit', '0x156f110', "string literal 'Study' (0x4679b1)", {'needle': b'Study'}), (4620024, 16, '.rodata', 'foundation', 'jump_table', '0x158cdc0', 'LLVM 4-entry relative switch jump table for 0x158cdc0 (0x467ef8)', {'classes': (0, 1, 2, 3), 'block_offsets': [361, 6881, 6899, 512]}), (4620040, 16, '.rodata', 'foundation', 'jump_table', '0x158cdc0', 'LLVM 4-entry relative switch jump table for 0x158cdc0 (0x467f08)', {'classes': (0, 1, 2, 3), 'block_offsets': [536, 6917, 6935, 880]}), (4620056, 24, '.rodata', 'foundation', 'jump_table', '0x158cdc0', 'LLVM 6-entry relative switch jump table for 0x158cdc0 (0x467f18)', {'classes': (0, 1, 2, 3, 4, 5), 'block_offsets': [904, 7379, 7397, 4351, 970, 5563]}), (4620080, 16, '.rodata', 'foundation', 'jump_table', '0x158cdc0', 'LLVM 4-entry relative switch jump table for 0x158cdc0 (0x467f30)', {'classes': (0, 1, 2, 3), 'block_offsets': [994, 7505, 7523, 1724]}), (4620096, 16, '.rodata', 'foundation', 'jump_table', '0x158cdc0', 'LLVM 4-entry relative switch jump table for 0x158cdc0 (0x467f40)', {'classes': (0, 1, 2, 3), 'block_offsets': [1756, 7541, 7559, 5364]}), (4620459, 13, '.rodata', 'foundation', 'rodata_lit', '0x1596860', "string literal 'code_location' (0x4680ab)", {'needle': b'code_location'}), (4620472, 34, '.rodata', 'foundation', 'rodata_lit', '0x1596860', "pointer-reached string literal 'struct BugAlertAck with 2 elements' (0x4680b8)", {'needle': b'struct BugAlertAck with 2 elements', 'pointer_reached': True}), (4620824, 42, '.rodata', 'foundation', 'rodata_lit', '0x1573090', "pointer-reached string literal 'struct SignedIndexedUpload with 3 elemen...' (0x468218)", {'needle': b'struct SignedIndexedUpload with 3 elements', 'pointer_reached': True}), (4621176, 11, '.rodata', 'foundation', 'rodata_lit', '0x158cdc0', "string literal 'slack alert' (0x468378)", {'needle': b'slack alert'}), (4621403, 11, '.rodata', 'foundation', 'rodata_lit', '0x1588690', "string literal 'invalid key' (0x46845b)", {'needle': b'invalid key'}), (4621956, 16, '.rodata', 'foundation', 'jump_table', '0x15a6680', 'LLVM 4-entry relative switch jump table for 0x15a6680 (0x468684)', {'classes': (0, 1, 2, 3), 'block_offsets': [47, 5205, 5192, 220]}), (4621972, 16, '.rodata', 'foundation', 'jump_table', '0x15a6680', 'LLVM 4-entry relative switch jump table for 0x15a6680 (0x468694)', {'classes': (0, 1, 2, 3), 'block_offsets': [259, 5236, 5218, 1331]}), (4621988, 24, '.rodata', 'foundation', 'jump_table', '0x15a6680', 'LLVM 6-entry relative switch jump table for 0x15a6680 (0x4686a4)', {'classes': (0, 1, 2, 3, 4, 5), 'block_offsets': [1373, 5565, 5541, 4285, 1392, 7025]}), (4622012, 16, '.rodata', 'foundation', 'jump_table', '0x15a6680', 'LLVM 4-entry relative switch jump table for 0x15a6680 (0x4686bc)', {'classes': (0, 1, 2, 3), 'block_offsets': [7189, 5702, 5678, 1434]}), (4622028, 16, '.rodata', 'foundation', 'jump_table', '0x15a6680', 'LLVM 4-entry relative switch jump table for 0x15a6680 (0x4686cc)', {'classes': (0, 1, 2, 3), 'block_offsets': [1474, 5752, 5726, 4807]}), (4622839, 11, '.rodata', 'foundation', 'rodata_lit', '0x15a6680', "string literal 'slack alert' (0x4689f7)", {'needle': b'slack alert'}), (4623071, 48, '.rodata', 'foundation', 'rodata_lit', '0x15a3b90', "string literal '{d(%Y-%m-%d %H:%M:%S.%f)} {l} {f}:{L} >>> {m...' covering 3 refs (0x468adf)", {'needle': b'{d(%Y-%m-%d %H:%M:%S.%f)} {l} {f}:{L} >>> {m}{n}', 'covered_addresses': ['0x468adf', '0x468aef', '0x468aff']}), (4623119, 26, '.rodata', 'foundation', 'rodata_lit', '0x15a3b90', "string literal 'assertion failed: !is_live' (0x468b0f)", {'needle': b'assertion failed: !is_live'}), (4623968, 104, '.rodata', 'foundation', 'rodata_lit', '0x15a3b90', '[usize; 13] string length table for lowercase crate names paired with 0x6400220 (0x468e60)', {'needle': b'\x04\x00\x00\x00\x00\x00\x00\x00\t\x00\x00\x00\x00\x00\x00\x00\x05\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x05\x00\x00\x00\x00\x00\x00\x00\x05\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\n\x00\x00\x00\x00\x00\x00\x00\t\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x07\x00\x00\x00\x00\x00\x00\x00'}), (4627380, 29, '.rodata', 'foundation', 'rodata_lit', '0x15d86b0', "string literal 'tokio_spawn_forever_scheduled' (0x469bb4)", {'needle': b'tokio_spawn_forever_scheduled'}), (4627431, 20, '.rodata', 'foundation', 'rodata_lit', '0x15d63c0', "string literal 'thread_spawn_forever' (0x469be7)", {'needle': b'thread_spawn_forever'}), (4627451, 19, '.rodata', 'foundation', 'rodata_lit', '0x15d6730', "string literal 'tokio_spawn_forever' (0x469bfb)", {'needle': b'tokio_spawn_forever'}), (4627470, 12, '.rodata', 'foundation', 'rodata_lit', '0x15d6730', "pointer-reached string literal 'discriminant' (0x469c0e)", {'needle': b'discriminant', 'pointer_reached': True}), (4627482, 14, '.rodata', 'foundation', 'rodata_lit', '0x15d6730', "pointer-reached string literal 'base/src/lu.rs' (0x469c1a)", {'needle': b'base/src/lu.rs', 'pointer_reached': True}), (4628548, 16, '.rodata', 'foundation', 'jump_table', '0x15ec6e0', 'LLVM 4-entry relative switch jump table for 0x15ec6e0 (0x46a044)', {'classes': (0, 1, 2, 3), 'block_offsets': [43, 1060, 1047, 469]}), (4628564, 16, '.rodata', 'foundation', 'jump_table', '0x15eccb0', 'LLVM 4-entry relative switch jump table for 0x15eccb0 (0x46a054)', {'classes': (0, 1, 2, 3), 'block_offsets': [43, 1080, 1067, 494]}), (4628580, 16, '.rodata', 'foundation', 'jump_table', '0x15ed290', 'LLVM 4-entry relative switch jump table for 0x15ed290 (0x46a064)', {'classes': (0, 1, 2, 3), 'block_offsets': [51, 94, 81, 984]}), (4629407, 42, '.rodata', 'foundation', 'rodata_lit', '0x15ec6e0', "string literal 'tokio_spawn_forever ended in an Ok variant' covering 3 refs (0x46a39f)", {'needle': b'tokio_spawn_forever ended in an Ok variant', 'covered_addresses': ['0x46a39f', '0x46a3af', '0x46a3b9']}), (4629956, 5, '.rodata', 'foundation', 'rodata_lit', '0x15eadd0', "pointer-reached string literal 'Error' from relative lookup table 0x46a838 (0x46a5c4)", {'needle': b'Error', 'pointer_reached': True}), (4629961, 5, '.rodata', 'foundation', 'rodata_lit', '0x15eadd0', "pointer-reached string literal 'Debug' from relative lookup table 0x46a838 (0x46a5c9)", {'needle': b'Debug', 'pointer_reached': True}), (4630076, 1, '.rodata', 'foundation', 'rodata_lit', '0x1588750', 'u8 constant 1 (0x46a63c)', {'needle': b'\x01'}), (4630584, 16, '.rodata', 'foundation', 'rel_lookup_table', '0x15eadd0', 'LLVM 4-entry relative lookup table for 0x15eadd0 (0x46a838)', {'strings': ('Error', 'Warn', 'Info', 'Debug'), 'targets': [4629956, 4562512, 4563356, 4629961]}), (4630624, 12, '.rodata', 'foundation', 'rel_lookup_table', '0x15eae00', 'LLVM 3-entry relative lookup table for 0x15eae00 (0x46a860)', {'strings': ('User', 'Library', 'Remote'), 'targets': [4563180, 4630041, 4630048]}), (4701264, 168, '.rodata', 'foundation', 'rel_lookup_table', '0x16a12b0', 'LLVM 42-entry relative lookup table for 0x16a12b0 (0x47bc50)', {'strings': ('NotFound', 'PermissionDenied', 'ConnectionRefused', 'ConnectionReset', 'HostUnreachable', 'NetworkUnreachable', 'ConnectionAborted', 'NotConnected', 'AddrInUse', 'AddrNotAvailable', 'NetworkDown', 'BrokenPipe', 'AlreadyExists', 'WouldBlock', 'NotADirectory', 'IsADirectory', 'DirectoryNotEmpty', 'ReadOnlyFilesystem', 'FilesystemLoop', 'StaleNetworkFileHandle', 'InvalidInput', 'InvalidData', 'TimedOut', 'WriteZero', 'StorageFull', 'NotSeekable', 'QuotaExceeded', 'FileTooLarge', 'ResourceBusy', 'ExecutableFileBusy', 'Deadlock', 'CrossesDevices', 'TooManyLinks', 'InvalidFilename', 'ArgumentListTooLong', 'Interrupted', 'Unsupported', 'UnexpectedEof', 'OutOfMemory', 'InProgress', 'Other', 'Uncategorized'), 'targets': [4558176, 4539856, 4700440, 4700457, 4700472, 4700487, 4700505, 4700522, 4700534, 4543312, 4700543, 4700554, 4700564, 4700577, 4700587, 4700600, 4700612, 4700629, 4700647, 4700661, 4700683, 4700695, 4558184, 4700706, 4700715, 4700726, 4700737, 4700750, 4700762, 4700774, 4560672, 4700792, 4700806, 4700818, 4700833, 4700852, 4700863, 4700874, 4700887, 4700898, 4700908, 4700913]}), (4822248, 12, '.rodata', 'foundation', 'rel_lookup_table', '0x17a21e0', 'LLVM 3-entry relative lookup table for 0x17a21e0 (0x4994e8)', {'strings': ('User', 'Library', 'Remote'), 'targets': [4563180, 4821682, 4821689]}), (4831744, 48, '.rodata', 'foundation', 'rel_lookup_table', '0x17aac70', 'LLVM 12-entry relative lookup table for 0x17aac70 (0x49ba00)', {'strings': ('inactive stream', 'unexpected frame type', 'payload too big', 'rejected', 'release capacity too big', 'stream ID overflowed', 'malformed headers', 'request URI missing scheme and authority', 'poll_reset after send_response is illegal', 'send_ping before received previous pong', 'sending SETTINGS before received previous ACK', 'sending PUSH_PROMISE to peer who disabled server push'), 'targets': [4831212, 4831227, 4831248, 4560344, 4831263, 4831287, 4831307, 4831324, 4831364, 4831405, 4831444, 4831489]}), (6218402, 19, '.rodata', 'foundation', 'rodata_lit', '0x24240b0', "string literal 'Registering request' (0x5ee2a2)", {'needle': b'Registering request'}), (6309140, 16, '.rodata', 'foundation', 'jump_table', '0x2b1d460', 'LLVM 4-entry relative switch jump table for 0x2b1d460 (0x604514)', {'classes': (0, 1, 2, 3), 'block_offsets': [119, 188, 845, 202]}), (6309860, 16, '.rodata', 'foundation', 'jump_table', '0x2b27960', 'LLVM 4-entry relative switch jump table for 0x2b27960 (0x6047e4)', {'classes': (0, 1, 2, 3), 'block_offsets': [119, 244, 188, 203]}), (6310164, 16, '.rodata', 'foundation', 'jump_table', '0x2b2b3f0', 'LLVM 4-entry relative switch jump table for 0x2b2b3f0 (0x604914)', {'classes': (0, 1, 2, 3), 'block_offsets': [119, 243, 187, 202]}), (6355448, 12, '.rodata', 'foundation', 'rel_lookup_table', '0x2c7cb60', 'LLVM 3-entry relative lookup table for 0x2c7cb60 (0x60f9f8)', {'strings': ('Stop', 'Return', 'SelfDestruct'), 'targets': [4562644, 6354805, 6354811]}), (6355492, 20, '.rodata', 'foundation', 'jump_table', '0x2cf08b0', 'LLVM 5-entry relative switch jump table for 0x2cf08b0 (0x60fa24)', {'classes': (0, 1, 2, 3, 4), 'block_offsets': [169, 464, 451, 207, 272]}), (6364356, 132, '.rodata', 'foundation', 'jump_table', '0x2d6b250', 'LLVM 33-entry relative switch jump table for 0x2d6b250 (0x611cc4)', {'classes': (0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 3, 1, 1, 1, 1, 1, 4, 1, 1, 1, 1, 1, 1, 5), 'block_offsets': [175, 365, 365, 365, 365, 365, 365, 365, 365, 365, 365, 1250, 365, 365, 365, 365, 365, 365, 365, 1402, 365, 365, 365, 365, 365, 1130, 365, 365, 365, 365, 365, 365, 422]}), (6369108, 132, '.rodata', 'foundation', 'jump_table', '0x2d7ac80', 'LLVM 33-entry relative switch jump table for 0x2d7ac80 (0x612f54)', {'classes': (0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 3, 1, 1, 1, 1, 1, 4, 1, 1, 1, 1, 1, 1, 5), 'block_offsets': [179, 466, 466, 466, 466, 466, 466, 466, 466, 466, 466, 1173, 466, 466, 466, 466, 466, 466, 466, 1325, 466, 466, 466, 466, 466, 1053, 466, 466, 466, 466, 466, 466, 523]}), (6369240, 132, '.rodata', 'foundation', 'jump_table', '0x2d7b3a0', 'LLVM 33-entry relative switch jump table for 0x2d7b3a0 (0x612fd8)', {'classes': (0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 3, 1, 1, 1, 1, 1, 4, 1, 1, 1, 1, 1, 1, 5), 'block_offsets': [179, 394, 394, 394, 394, 394, 394, 394, 394, 394, 394, 1317, 394, 394, 394, 394, 394, 394, 394, 1469, 394, 394, 394, 394, 394, 1197, 394, 394, 394, 394, 394, 394, 451]}), (6383389, 63, '.rodata', 'foundation', 'rodata_lit', '0x2cf08b0', "string literal 'Unfold must not be polled after it returned ...' (0x61671d)", {'needle': b'Unfold must not be polled after it returned `Poll::Ready(None)`'}), (6414392, 12, '.rodata', 'foundation', 'rel_lookup_table', '0x2e6eab0', 'LLVM 3-entry relative lookup table for 0x2e6eab0 (0x61e038)', {'strings': ('User', 'Library', 'Remote'), 'targets': [4563180, 6414350, 6414357]}), (6414504, 48, '.rodata', 'foundation', 'rel_lookup_table', '0x2e6eaf0', 'LLVM 12-entry relative lookup table for 0x2e6eaf0 (0x61e0a8)', {'strings': ('InactiveStreamId', 'UnexpectedFrameType', 'PayloadTooBig', 'Rejected', 'ReleaseCapacityTooBig', 'OverflowedStreamId', 'MalformedHeaders', 'MissingUriSchemeAndAuthority', 'PollResetAfterSendResponse', 'SendPingWhilePending', 'SendSettingsWhilePending', 'PeerDisabledServerPush'), 'targets': [4522992, 6414159, 6414178, 4561152, 6414191, 6414212, 4548224, 6414230, 6414258, 6414284, 6414304, 6414328]}), (6417321, 18, '.rodata', 'foundation', 'rodata_lit', '0x2e71680', "pointer-reached string literal 'UnsupportedVersion' from relative lookup table 0x61f580 (0x61eba9)", {'needle': b'UnsupportedVersion', 'pointer_reached': True}), (6417339, 24, '.rodata', 'foundation', 'rodata_lit', '0x2e71680', "pointer-reached string literal 'UnsupportedRequestMethod' from relative lookup table 0x61f580 (0x61ebbb)", {'needle': b'UnsupportedRequestMethod', 'pointer_reached': True}), (6417363, 21, '.rodata', 'foundation', 'rodata_lit', '0x2e71680', "pointer-reached string literal 'UnsupportedStatusCode' from relative lookup table 0x61f580 (0x61ebd3)", {'needle': b'UnsupportedStatusCode', 'pointer_reached': True}), (6417384, 19, '.rodata', 'foundation', 'rodata_lit', '0x2e71680', "pointer-reached string literal 'AbsoluteUriRequired' from relative lookup table 0x61f580 (0x61ebe8)", {'needle': b'AbsoluteUriRequired', 'pointer_reached': True}), (6417403, 9, '.rodata', 'foundation', 'rodata_lit', '0x2e71680', "pointer-reached string literal 'NoUpgrade' from relative lookup table 0x61f580 (0x61ebfb)", {'needle': b'NoUpgrade', 'pointer_reached': True}), (6417412, 13, '.rodata', 'foundation', 'rodata_lit', '0x2e71680', "pointer-reached string literal 'ManualUpgrade' from relative lookup table 0x61f580 (0x61ec04)", {'needle': b'ManualUpgrade', 'pointer_reached': True}), (6417425, 23, '.rodata', 'foundation', 'rodata_lit', '0x2e71680', "pointer-reached string literal 'WithoutShutdownNonHttp1' from relative lookup table 0x61f580 (0x61ec11)", {'needle': b'WithoutShutdownNonHttp1', 'pointer_reached': True}), (6417448, 12, '.rodata', 'foundation', 'rodata_lit', '0x2e71680', "pointer-reached string literal 'DispatchGone' from relative lookup table 0x61f580 (0x61ec28)", {'needle': b'DispatchGone', 'pointer_reached': True}), (6419840, 52, '.rodata', 'foundation', 'rel_lookup_table', '0x2e71680', 'LLVM 13-entry relative lookup table for 0x2e71680 (0x61f580)', {'strings': ('Body', 'BodyWriteAborted', 'MakeService', 'Service', 'UnexpectedHeader', 'UnsupportedVersion', 'UnsupportedRequestMethod', 'UnsupportedStatusCode', 'AbsoluteUriRequired', 'NoUpgrade', 'ManualUpgrade', 'WithoutShutdownNonHttp1', 'DispatchGone'), 'targets': [4562976, 4525296, 6417303, 6417314, 4546960, 6417321, 6417339, 6417363, 6417384, 6417403, 6417412, 6417425, 6417448]}), (6429656, 44, '.rodata', 'foundation', 'rel_lookup_table', '0x2e85230', 'LLVM 11-entry relative lookup table for 0x2e85230 (0x621bd8)', {'strings': ('Body', 'MakeService', 'Service', 'UnexpectedHeader', 'UnsupportedVersion', 'UnsupportedRequestMethod', 'UnsupportedStatusCode', 'AbsoluteUriRequired', 'NoUpgrade', 'ManualUpgrade', 'WithoutShutdownNonHttp1'), 'targets': [4562976, 6427644, 6427655, 4546960, 6427662, 6427680, 6427704, 6427725, 6427744, 6427753, 6427766]}), (6434480, 12, '.rodata', 'foundation', 'rel_lookup_table', '0x2e91a40', 'LLVM 3-entry relative lookup table for 0x2e91a40 (0x622eb0)', {'strings': ('User', 'Library', 'Remote'), 'targets': [4563180, 6434443, 6434450]}), (6434592, 48, '.rodata', 'foundation', 'rel_lookup_table', '0x2e91a70', 'LLVM 12-entry relative lookup table for 0x2e91a70 (0x622f20)', {'strings': ('InactiveStreamId', 'UnexpectedFrameType', 'PayloadTooBig', 'Rejected', 'ReleaseCapacityTooBig', 'OverflowedStreamId', 'MalformedHeaders', 'MissingUriSchemeAndAuthority', 'PollResetAfterSendResponse', 'SendPingWhilePending', 'SendSettingsWhilePending', 'PeerDisabledServerPush'), 'targets': [4522992, 6434252, 6434271, 4561152, 6434284, 6434305, 4548224, 6434323, 6434351, 6434377, 6434397, 6434421]}), (8151649, 20, '.rodata', 'foundation', 'rodata_lit', '0x3f1a2e0', "string literal 'occupied entry index' (0x7c6261)", {'needle': b'occupied entry index'}), (8205944, 12, '.rodata', 'foundation', 'rel_lookup_table', '0x44db530', 'LLVM 3-entry relative lookup table for 0x44db530 (0x7d3678)', {'strings': ('Stop', 'Return', 'SelfDestruct'), 'targets': [4562644, 8205529, 8205535]}), (8206180, 28, '.rodata', 'foundation', 'jump_table', '0x452b0a0', 'LLVM 7-entry relative switch jump table for 0x452b0a0 (0x7d3764)', {'classes': (0, 1, 2, 3, 3, 4, 5), 'block_offsets': [427, 278, 179, 94, 94, 339, 486]}), (8206208, 52, '.rodata', 'foundation', 'jump_table', '0x452b0a0', 'LLVM 13-entry relative switch jump table for 0x452b0a0 (0x7d3780)', {'classes': (0, 1, 2, 3, 4, 5, 4, 6, 7, 8, 9, 10, 11), 'block_offsets': [1531, 1570, 1063, 1437, 402, 986, 402, 1024, 2074, 870, 2007, 656, 720]}), (8238256, 11, '.rodata', 'foundation', 'rodata_lit', '0x3738310', "string literal 'StakingLink' (0x7db4b0)", {'needle': b'StakingLink'}), (9530225, 31, '.rodata', 'foundation', 'rodata_lit', '0x596f010', "string literal 'OutcomeSubDeployerActionVariant' (0x916b71)", {'needle': b'OutcomeSubDeployerActionVariant'}), (9532133, 2, '.rodata', 'foundation', 'rodata_lit', '0x4da7e20', "pointer-reached string literal 'l1' (0x9172e5)", {'needle': b'l1', 'pointer_reached': True}), (9532135, 11, '.rodata', 'foundation', 'rodata_lit', '0x4da5d60', "pointer-reached string literal 'begin_block' (0x9172e7)", {'needle': b'begin_block', 'pointer_reached': True}), (9548752, 1, '.rodata', 'foundation', 'rodata_lit', '0x50e0970', "string literal ']' (0x91b3d0)", {'needle': b']'}), (9607644, 2, '.rodata', 'foundation', 'rodata_lit', '0x50ddcc0', "string literal 'vs' (0x9299dc)", {'needle': b'vs'}), (9607646, 2, '.rodata', 'foundation', 'rodata_lit', '0x50ddcc0', "string literal 'hb' (0x9299de)", {'needle': b'hb'}), (9607648, 3, '.rodata', 'foundation', 'rodata_lit', '0x50ddcc0', "string literal 'hbm' (0x9299e0)", {'needle': b'hbm'}), (9680507, 25, '.rodata', 'foundation', 'rodata_lit', '0x5a79380', "string literal 'override fraction updater' (0x93b67b)", {'needle': b'override fraction updater'}), (9680627, 20, '.rodata', 'foundation', 'rodata_lit', '0x5a7b160', "string literal 'consensus out_recver' (0x93b6f3)", {'needle': b'consensus out_recver'}), (9684544, 12, '.rodata', 'foundation', 'rel_lookup_table', '0x5a2e1e0', 'LLVM 3-entry relative lookup table for 0x5a2e1e0 (0x93c640)', {'strings': ('Stop', 'Return', 'SelfDestruct'), 'targets': [4562644, 9684240, 9684246]}), (9714464, 168, '.rodata', 'foundation', 'rel_lookup_table', '0x5c383f0', 'LLVM 42-entry relative lookup table for 0x5c383f0 (0x943b20)', {'strings': ('NotFound', 'PermissionDenied', 'ConnectionRefused', 'ConnectionReset', 'HostUnreachable', 'NetworkUnreachable', 'ConnectionAborted', 'NotConnected', 'AddrInUse', 'AddrNotAvailable', 'NetworkDown', 'BrokenPipe', 'AlreadyExists', 'WouldBlock', 'NotADirectory', 'IsADirectory', 'DirectoryNotEmpty', 'ReadOnlyFilesystem', 'FilesystemLoop', 'StaleNetworkFileHandle', 'InvalidInput', 'InvalidData', 'TimedOut', 'WriteZero', 'StorageFull', 'NotSeekable', 'QuotaExceeded', 'FileTooLarge', 'ResourceBusy', 'ExecutableFileBusy', 'Deadlock', 'CrossesDevices', 'TooManyLinks', 'InvalidFilename', 'ArgumentListTooLong', 'Interrupted', 'Unsupported', 'UnexpectedEof', 'OutOfMemory', 'InProgress', 'Other', 'Uncategorized'), 'targets': [4558176, 4539856, 9712104, 9712121, 9712136, 9712151, 9712169, 9712186, 9712198, 4543312, 9712207, 9712218, 9712228, 9712241, 9712251, 9712264, 9712276, 9712293, 9712311, 9712325, 9712347, 9712359, 4558184, 9712370, 9712379, 9712390, 9712401, 9712414, 9712426, 9712438, 4560672, 9712456, 9712470, 9712482, 9712497, 9712516, 9712527, 9712538, 9712551, 9712562, 9712572, 9712577]})]

POINTER_ONLY_SPECS = [(104848824, 8, ['foundation'], 'local_key', '0x150b310', 'text', ['0x154d330'], 'LocalKey function pointer -> 0x154d330 (0x63fddb8)'), (104855056, 32, ['foundation'], 'str_ptr_4', '0x1585990', 'rodata', ['0x4683d5', '0x4683d5', '0x4683de', '0x457e20'], '4-entry URL string pointer table (0x63ff610)'), (104858144, 104, ['foundation'], 'str_ptr_13', '0x15a3b90', 'rodata', ['0x459f9c', '0x466b47', '0x466b50', '0x45a12c', '0x466b55', '0x466b5a', '0x466b5f', '0x466b61', '0x45a1fc', '0x466b63', '0x466b6d', '0x466b76', '0x466b78'], '13-entry lowercase crate-name string pointer table paired with 0x468e60 (0x6400220)'), (105671800, 32, ['foundation'], 'fn_ptr_4', '0x15d6fd0', 'text', ['0x5cee5a0', '0x5cee590', '0x5cee5c0', '0x5cee570'], '4-entry function pointer table (0x64c6c78)')]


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
        # Parse .symtab for resolving relative lookup table string targets
        self.syms = []
        for idx, s in enumerate(self.sh):
            if s[1] == 2:  # SHT_SYMTAB
                raw_sym = self.sec_bytes(idx)
                for off in range(0, len(raw_sym), 24):
                    st_name, st_info, st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", raw_sym, off)
                    self.syms.append((st_name, st_info, st_shndx, st_val, st_size))
                break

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

    def sym_rodata_bytes(self, sym_idx: int, extra_off: int = 0) -> bytes:
        _, _, st_shndx, st_val, _ = self.syms[sym_idx]
        if st_shndx == 0 or st_shndx >= len(self.sh):
            return b""
        sb = self.sec_bytes(st_shndx)
        start = st_val + extra_off
        return sb[start:] if 0 <= start <= len(sb) else b""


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
    with tempfile.TemporaryDirectory(prefix=f"w5g_data_{label}_") as td:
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
            [rustc, *RUSTC_FLAGS, "--crate-name=data_closure_w5g", str(HERE / "src.rs"), "-o", str(src_o)],
            cwd=td_p, env=env, capture_output=True, text=True,
        )
        check(r.returncode == 0, f"rustc src.rs ({label}) failed: {r.stderr[-1000:]}")
        out["src"] = src_o.read_bytes()

        for key, src_name, leaf_name, remap_dst, _llc in LOC_PROBES:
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
    loc_objs = {k: ElfObj(objs_a[k]) for k, *_ in LOC_PROBES}

    src_ro = [(nm, obj_src.sec_bytes(i), obj_src.relas_for(i)) for i, nm in enumerate(obj_src.names) if nm.startswith(".rodata")]
    src_relro = [(nm, obj_src.sec_bytes(i), obj_src.relas_for(i)) for i, nm in enumerate(obj_src.names) if nm.startswith(".data.rel.ro")]
    src_data = [(nm, obj_src.sec_bytes(i), obj_src.relas_for(i)) for i, nm in enumerate(obj_src.names) if nm.startswith(".data.") and not nm.startswith(".data.rel.ro")]
    unfold_ro = [(nm, loc_objs["loc_unfold"].sec_bytes(i), loc_objs["loc_unfold"].relas_for(i)) for i, nm in enumerate(loc_objs["loc_unfold"].names) if nm.startswith(".rodata")]

    compiled_jt_classes = {}
    compiled_rlt_secs = {}  # (n_entries, tuple(prefix_bytes)) -> (sec_name, relas)
    for nm, sb, rels in src_ro:
        if len(sb) > 0 and len(sb) % 4 == 0 and len(rels) == len(sb) // 4:
            if nm.endswith(".rel"):
                # LLVM RelLookupTableConverter table: every R_X86_64_PC32 entry has addend = ro + off_in_target_sec
                rels_sorted = sorted(rels)
                if all(rt == R_X86_64_PC32 and ro == idx * 4 and ra >= ro for idx, (ro, _sym, rt, ra) in enumerate(rels_sorted)):
                    compiled_rlt_secs[nm] = rels_sorted
            else:
                keys = [(sym, ra - ro) for ro, sym, _rt, ra in sorted(rels)]
                uniq = {}
                cls = tuple(uniq.setdefault(k, len(uniq)) for k in keys)
                compiled_jt_classes[cls] = nm

    def find_compiled_rlt(strings: tuple) -> str:
        n = len(strings)
        for nm, rels_sorted in compiled_rlt_secs.items():
            if len(rels_sorted) != n:
                continue
            ok = True
            for (ro, sym, _rt, ra), s in zip(rels_sorted, strings):
                sb_tail = obj_src.sym_rodata_bytes(sym, ra - ro)
                if not sb_tail.startswith(s.encode("ascii")):
                    ok = False
                    break
            if ok:
                return nm
        return None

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

    empty_tbl_sec = relro_index.get((32, (0,), b"\x00" * 32))
    check(empty_tbl_sec is not None, "src.o missing 32-byte EMPTY_RAW_TABLE")

    tmeta_want = struct.pack(
        "<QIIQQQQQQQQQQQ",
        2, 1, 247,
        0, 19,
        0, 8,
        0, 1,
        0, 0,
        0, 8,
        0,
    ) + struct.pack("<QQ", 14, 2)
    # Verify layout cleanly: 8 + 4 + 4 + 16*6 + 8 = 120 B
    tmeta_want = struct.pack("<QII", 2, 1, 247) + struct.pack("<QQ", 0, 19) + struct.pack("<QQ", 0, 8) + struct.pack("<QQ", 0, 1) + struct.pack("<QQ", 0, 0) + struct.pack("<QQ", 0, 8) + struct.pack("<QQ", 0, 14) + struct.pack("<Q", 2)
    tmeta_sec = relro_index.get((120, (16, 32, 48, 64, 72, 80, 96), tmeta_want))
    check(tmeta_sec is not None, "src.o missing 120-byte TRACING_META_120")

    lazy_16_want = b"\x00" * 8 + struct.pack("<Q", 3)
    lazy_16_sec = data_index.get((16, (0,), lazy_16_want))
    check(lazy_16_sec is not None, "src.o missing 16-byte .data LazyLock<u64>")

    lazy_24_want = b"\x00" * 16 + struct.pack("<Q", 3)
    lazy_24_sec = data_index.get((24, (0,), lazy_24_want))
    check(lazy_24_sec is not None, "src.o missing 24-byte .data LazyLock<[u8; 16]>")

    lazy_48_want = b"\x00" * 40 + struct.pack("<Q", 3)
    lazy_48_sec = data_index.get((48, (0,), lazy_48_want))
    check(lazy_48_sec is not None, "src.o missing 48-byte .data LazyLock<[u8; 40]>")

    lazy_624_want = b"\x00" * 616 + struct.pack("<Q", 3)
    lazy_624_sec = data_index.get((624, (0,), lazy_624_want))
    check(lazy_624_sec is not None, "src.o missing 624-byte .data LazyLock<[u8; 616]>")

    callsite_24_want = b"\x00" * 16 + struct.pack("<Q", 0xFF)
    callsite_24_sec = data_index.get((24, (0,), callsite_24_want))
    check(callsite_24_sec is not None, "src.o missing 24-byte .data DefaultCallsite24")

    loc_map = {}
    for key, src_name, _leaf, _remap, llc in LOC_PROBES:
        lo = loc_objs[key]
        hit = None
        for i, nm in enumerate(lo.names):
            if nm.startswith(".data.rel.ro") and lo.sh[i][5] == 24:
                sb = lo.sec_bytes(i)
                rels = lo.relas_for(i)
                if len(rels) == 1 and rels[0][0] == 0 and struct.unpack_from("<QII", sb, 8) == llc:
                    hit = (sb, nm, src_name)
                    break
        check(hit is not None, f"{key}.o missing Location{llc}")
        loc_map[key] = hit

    data_bin = bytearray()
    records = []
    shard_windows = []

    for idx, (va, size, sec_nm, comp_nm, kind, ref_fn, label, extra) in enumerate(SHARD_SPECS):
        rec_id = f"node115-w5g-data-{comp_nm}-{va:x}"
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
        elif kind == "rodata_loc_unfold":
            needle = extra["needle"]
            check(len(needle) == size, f"size mismatch for {va:#x}")
            hit_sec = next((nm for nm, sb, _ in unfold_ro if needle in sb), None)
            check(hit_sec is not None, f"loc_unfold.o .rodata missing {va:#x}")
            comp = needle
            compiled_sec = hit_sec
            src_file = "loc_unfold.rs"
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
        elif kind == "rel_lookup_table":
            strings = extra["strings"]
            targets = extra["targets"]
            check(len(strings) == len(targets) and len(targets) * 4 == size, f"rlt size mismatch for {va:#x}")
            hit_sec = find_compiled_rlt(strings)
            check(hit_sec is not None, f"src.o missing .rodata..Lswitch.table.*.rel for {va:#x} ({len(strings)} entries)")
            comp = b"".join(struct.pack("<i", tva - va) for tva in targets)
            compiled_sec = hit_sec
            rec_extra["rel_lookup_targets"] = [hex(t) for t in targets]
            rec_extra["rel_lookup_strings"] = list(strings)
        elif kind == "relro_str_slice":
            wb = struct.pack("<QQ", 0, extra["str_len"])
            nm = relro_index.get((16, (0,), wb))
            check(nm is not None, f"src.o missing &'static str fat pointer len={extra['str_len']} for {va:#x}")
            comp, compiled_sec = wb, nm
            relocs = extra["relocs"]
            if extra.get("pointer_reached"):
                rec_extra["pointer_reached"] = True
        elif kind == "relro_loc":
            comp, compiled_sec, src_file = loc_map[extra["loc_key"]]
            relocs = extra["relocs"]
        elif kind == "relro_empty_table":
            comp, compiled_sec = b"\x00" * 32, empty_tbl_sec
            relocs = extra["relocs"]
            if "covered_addresses" in extra:
                rec_extra["covered_addresses"] = extra["covered_addresses"]
        elif kind == "relro_tracing_meta_120":
            comp, compiled_sec = tmeta_want, tmeta_sec
            relocs = extra["relocs"]
            if extra.get("pointer_reached"):
                rec_extra["pointer_reached"] = True
        elif kind == "relro_vtable":
            comp, compiled_sec = vt_map[extra["vtable_key"]]
            relocs = extra["relocs"]
            if extra.get("pointer_reached"):
                rec_extra["pointer_reached"] = True
        elif kind == "data_lazylock_16":
            comp, compiled_sec = lazy_16_want, lazy_16_sec
            relocs = extra["relocs"]
            if "covered_addresses" in extra:
                rec_extra["covered_addresses"] = extra["covered_addresses"]
        elif kind == "data_lazylock_24":
            comp, compiled_sec = lazy_24_want, lazy_24_sec
            relocs = extra["relocs"]
            if "covered_addresses" in extra:
                rec_extra["covered_addresses"] = extra["covered_addresses"]
        elif kind == "data_lazylock_48":
            comp, compiled_sec = lazy_48_want, lazy_48_sec
            relocs = extra["relocs"]
            if "covered_addresses" in extra:
                rec_extra["covered_addresses"] = extra["covered_addresses"]
        elif kind == "data_lazylock_624":
            comp, compiled_sec = lazy_624_want, lazy_624_sec
            relocs = extra["relocs"]
            if "covered_addresses" in extra:
                rec_extra["covered_addresses"] = extra["covered_addresses"]
        elif kind == "data_named_lazy_72":
            wb = struct.pack("<QQQ", 0, 0, extra["str_len"]) + b"\x00" * 40 + struct.pack("<Q", 3)
            nm = data_index.get((72, (0, 8), wb))
            check(nm is not None, f"src.o missing 72-byte NamedLazy72 str_len={extra['str_len']} for {va:#x}")
            comp, compiled_sec = wb, nm
            relocs = extra["relocs"]
            if "covered_addresses" in extra:
                rec_extra["covered_addresses"] = extra["covered_addresses"]
        elif kind == "data_callsite_24":
            comp, compiled_sec = callsite_24_want, callsite_24_sec
            relocs = extra["relocs"]
            if "covered_addresses" in extra:
                rec_extra["covered_addresses"] = extra["covered_addresses"]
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
            "id": f"node115-w5g-ptronly-{va:x}",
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
        "components": ["foundation"],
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
        "deferred_sub_object_refs": DEFERRED_SUB_OBJECT_REFS,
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
        f"deferred_sub_object_refs: {len(DEFERRED_SUB_OBJECT_REFS)}",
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
    bad_rlt_idx=None,
    bad_ptronly_idx=None,
    inject_ptronly_in_shard=False,
    inject_overlap_va=None,
):
    if ctx is None:
        ctx = build_verify_ctx(root)
    raw, secs, rela_dyn, fde_starts = ctx["raw"], ctx["secs"], ctx["rela_dyn"], ctx["fde_starts"]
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
    ro_s = secs[".rodata"]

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
            if "rel_lookup_targets" in rec:
                rlts = [int(x, 0) for x in rec["rel_lookup_targets"]]
                rstrs = rec["rel_lookup_strings"]
                if bad_rlt_idx == idx:
                    rlts[0] += 1
                check(len(rlts) == len(rstrs) and len(rlts) * 4 == sz, f"rlt count mismatch at {va:#x}")
                for k, (tva, s) in enumerate(zip(rlts, rstrs)):
                    nv, = struct.unpack_from("<i", tgt, k * 4)
                    check(tva - va == nv, f"rlt entry mismatch at {va:#x}+{k * 4}")
                    check(ro_s["address"] <= tva < ro_s["address"] + ro_s["size"], f"rlt target {tva:#x} outside .rodata")
                    check(span_contains(all_data_spans, tva), f"rlt target {tva:#x} not covered")
                    toff = ro_s["offset"] + (tva - ro_s["address"])
                    sb = s.encode("ascii")
                    check(raw[toff : toff + len(sb)] == sb, f"rlt target bytes mismatch at {tva:#x}")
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
            check(rela_dyn.get(va + r["offset"]) == (R_X86_64_RELATIVE, r["addend"]),
                  f"pointer-only .rela.dyn mismatch at {va + r['offset']:#x}")
            ra = r["addend"]
            if text_s["address"] <= ra < text_s["address"] + text_s["size"]:
                check(ra in fde_starts, f"pointer-only .text target {ra:#x} not FDE start")
            else:
                check(span_contains(all_data_spans, ra), f"pointer-only data target {ra:#x} not covered")
            ptronly_slots += 1

    new_spans.sort()
    for i in range(len(new_spans) - 1):
        check(new_spans[i][1] <= new_spans[i + 1][0],
              f"internal overlap {new_spans[i][0]:#x}..{new_spans[i][1]:#x} vs {new_spans[i + 1][0]:#x}")
    i = j = 0
    while i < len(new_spans) and j < len(other_spans):
        s1, e1 = new_spans[i]
        s2, e2 = other_spans[j]
        if e1 <= s2:
            i += 1
        elif e2 <= s1:
            j += 1
        else:
            raise ValueError(f"FAIL: overlap with existing shard: {s1:#x}..{e1:#x} vs {s2:#x}..{e2:#x}")

    check(SHARD_REL in dw["shards"], f"{SHARD_REL} not wired in research/data-windows.json")
    for rel in (SHARD_REL, DATA_BIN_REL, RECORDS_REL):
        check(dw["evidence_sha256"].get(rel) == sha256_bytes((root / rel).read_bytes()),
              f"evidence_sha256 mismatch for {rel}")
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
    str_i = next(i for i, r in enumerate(recs) if r["section"] == ".rodata" and "jump_table_block_offsets" not in r and "rel_lookup_targets" not in r)
    jt_i = next(i for i, r in enumerate(recs) if "jump_table_block_offsets" in r)
    rlt_i = next(i for i, r in enumerate(recs) if "rel_lookup_targets" in r)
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
        ("bad_rel_lookup_target", dict(bad_rlt_idx=rlt_i)),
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
