#!/usr/bin/env python3
"""Independent zero-peeking relocation placement for 22 node #115 storage windows (Wave 2).

Resolves all 277 x86-64 PC32 relocations across 22 first-party storage windows
(7,704 B total) in artifacts/node/115/hl-node (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301) without
reading any displacement bytes from the 22 target storage windows:

  - .text targets: looked up by registered window ID in research/byte-windows.json
  - .plt targets: parsed from .rela.plt + .dynsym/.dynstr and matched to .plt jmp stubs
  - .got targets: resolved via .rela.dyn R_X86_64_GLOB_DAT symbol name, .rela.dyn
    R_X86_64_RELATIVE addend matching a registered window start, or cross-checked
    external non-storage registered witnesses (foundation + constants) for GLOBAL_CHAIN
  - .data targets: resolved via cross-checked external non-storage registered witnesses
    (abci + transport) verified against .rela.dyn + OnceState::Incomplete (+0x18 == 3)
  - .rodata targets: matched by unique byte signature (count == 1) or exact 12-entry
    relative jump table scan against the window's known case offsets
  - .data.rel.ro targets: matched by .rela.dyn-resolved Rust trait vtable method pointers,
    vtable-adjacent core::panic::Location records, unique/ordered Location records,
    and contiguous &[&str] / pointer tables
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET_NAME = "RE-009-i3910-storage-relocations-wave2"

# Unique .rodata signatures (each verified count == 1 across all of .rodata)
RODATA_UNIQUE_HEX: dict[str, str] = {
    "ro:checkpoint": "c00b2f636865636b706f696e74002c46",
    "ro:slash": "c0012fc00010726561645f746f5f7374",
    "ro:empty_prefix": "c000246d696e203e206d61782c206f72",
    "ro:evm_db_hub_slow": "c0102f65766d5f64625f6875625f736c",
    "ro:evm_db_hub_fast": "c0102f65766d5f64625f6875625f6661",
    "ro:checkpoint_complete": "c0152f434845434b504f494e545f434f",
    "ro:hl_data_db_hub": "c0182f68797065726c69717569645f64",
    "ro:hl_data": "c0112f68797065726c69717569645f64",
    "ro:db_home_bundle_msg": "2464625f686f6d6520636f6e7461696e",
    "ro:pub_binary_md": "5075626c697368657242696e6172794d645f75706c6f6164",
    "ro:er_binary_metadata": "657242696e6172794d657461646174617a69705f616e645f",
    "ro:blake3_iv": "67e6096a85ae67bb72f36e3c3af54fa57f520e518c68059b",
    "ro:exchange": "45786368616e67650000100000000000",
    "ro:evm_state": "45766d53746174650000000000408f40",
    "ro:rocksdb_cur_mem": "726f636b7364622e6375722d73697a65",
    "ro:rocksdb_block_cache": "726f636b7364622e626c6f636b2d6361",
    "ro:rocksdb_size_mem": "726f636b7364622e73697a652d616c6c",
    "ro:display_err_shard": (
        "6120446973706c617920696d706c656d656e746174696f6e2072657475726e65"
        "6420616e206572726f7220756e65787065637465646c79527063436f756c6420"
    ),
    "ro:rpc": "527063436f756c64206e6f7420637265",
    "ro:shard_len_table": "080000000000000003000000000000000800000000000000696e7465726e616c",
    "ro:display_err_cgu2": (
        "6120446973706c617920696d706c656d656e746174696f6e2072657475726e65"
        "6420616e206572726f7220756e65787065637465646c796d6964203e206c656e"
    ),
    "ro:display_err_cgu3": (
        "6120446973706c617920696d706c656d656e746174696f6e2072657475726e65"
        "6420616e206572726f7220756e65787065637465646c796173796e635f6c6f61"
    ),
}

INDEXED_ARTIFACT_JT_CASES = [33, 147, 106, 247, 247, 247, 247, 247, 247, 247, 247, 188]

# 22 Wave-2 first-party storage windows and their semantic relocation specs:
#   (window_id, category, [(offset, addend, target_key), ...])
WINDOW_SPECS: list[tuple[str, str, list[tuple[int, int, str]]]] = [
    (
        "node115-fp-w3-enum-indexed-artifact-content-json-1500470",
        "indexed_artifact_json_visit_str",
        [
            (20, -4, "jt:node115-fp-w3-enum-indexed-artifact-content-json-1500470"),
            (201, -4, "ro:er_binary_metadata"),
            (209, -4, "ro:pub_binary_md"),
            (251, -4, "drr:indexed_artifact_fields:0"),
            (273, -4, "reg:node115-rmp-json-w13-159abc0"),
        ],
    ),
    (
        "node115-fp-w3-enum-indexed-artifact-content-json-57c41a0",
        "indexed_artifact_json_visit_str",
        [
            (20, -4, "jt:node115-fp-w3-enum-indexed-artifact-content-json-57c41a0"),
            (201, -4, "ro:er_binary_metadata"),
            (209, -4, "ro:pub_binary_md"),
            (251, -4, "drr:indexed_artifact_fields:1"),
            (273, -4, "reg:node115-rmp-json-w13-4effa40"),
        ],
    ),
    (
        "node115-fp-w5-storage-16928b0",
        "evm_db_hub_dir",
        [
            (17, -4, "got_ext:global_chain"),
            (45, -4, "reg:node115-sysroot-storage-shard-1692890"),
            (57, -4, "ro:hl_data"),
            (64, -4, "got_reg:node115-thinlto-141e3a0"),
            (97, -4, "ro:evm_db_hub_fast"),
            (133, -4, "got_reg:node115-native-w3-tls-0320"),
            (188, -4, "drr:vtable:node115-rsc-1692c30"),
            (195, -4, "drr:loc_once:node115-rsc-1692c30"),
            (211, -4, "got_reg:node115-std-5c87d50"),
            (242, -4, "got_reg:node115-native-w3-tls-0320"),
            (250, -4, "plt:_Unwind_Resume"),
        ],
    ),
    (
        "node115-fp-w5-storage-16929b0",
        "evm_db_hub_dir",
        [
            (17, -4, "got_ext:global_chain"),
            (45, -4, "reg:node115-sysroot-storage-shard-1692890"),
            (57, -4, "ro:hl_data"),
            (64, -4, "got_reg:node115-thinlto-141e3a0"),
            (97, -4, "ro:evm_db_hub_slow"),
            (133, -4, "got_reg:node115-native-w3-tls-0320"),
            (188, -4, "drr:vtable:node115-rsc-1692c30"),
            (195, -4, "drr:loc_once:node115-rsc-1692c30"),
            (211, -4, "got_reg:node115-std-5c87d50"),
            (242, -4, "got_reg:node115-native-w3-tls-0320"),
            (250, -4, "plt:_Unwind_Resume"),
        ],
    ),
    (
        "node115-fp-w5-storage-1692ab0",
        "checkpoint_home_dir",
        [
            (35, -4, "reg:node115-fp-w5-storage-1692bf0"),
            (47, -4, "ro:checkpoint"),
            (54, -4, "got_reg:node115-thinlto-141e3a0"),
            (82, -4, "reg:node115-sysroot-storage-shard-1692890"),
            (104, -4, "got_reg:node115-std-1689420"),
            (116, -4, "ro:slash"),
            (150, -4, "got_reg:node115-native-w3-tls-0320"),
            (189, -4, "got_reg:node115-native-w3-tls-0320"),
            (197, -4, "plt:_Unwind_Resume"),
        ],
    ),
    (
        "node115-fp-w5-storage-1692bf0",
        "checkpoint_home_display",
        [
            (22, -4, "reg:node115-sysroot-storage-shard-1696d50"),
            (41, -4, "ro:empty_prefix"),
            (52, -4, "got_reg:node115-std-1680500"),
        ],
    ),
    (
        "node115-fp-w6-storage-1692ff0",
        "rocksdb_checkpoint_stats",
        [
            (28, -4, "reg:node115-fp-w5-storage-1692ab0"),
            (53, -4, "reg:node115-fp-storage-shard-1696b90"),
            (72, -4, "got_reg:node115-fp-storage-checkpoint-1500d20"),
            (95, -4, "got_reg:node115-native-w3-tls-0320"),
            (110, -4, "data_ext:once_lock_state"),
            (125, -4, "ro:rocksdb_cur_mem"),
            (146, -4, "ro:rocksdb_block_cache"),
            (170, -4, "ro:rocksdb_size_mem"),
            (296, -4, "reg:node115-sysroot-storage-native-16941e0"),
            (309, -4, "reg:node115-sysroot-storage-props-16957a0"),
            (325, -4, "reg:node115-fp-w5-storage-1692ab0"),
            (351, -4, "reg:node115-fp-w9-storage-1692ca0"),
            (372, -4, "got_reg:node115-native-w3-tls-0320"),
            (422, -4, "data_ext:once_lock"),
            (444, -4, "data_ext:once_lock_state"),
            (451, -4, "drr:vtable:node115-btree-once-w12-1568980"),
            (458, -4, "drr:loc_once:node115-btree-once-w12-1568980"),
            (474, -4, "got_reg:node115-std-5c87d50"),
            (521, -4, "got_reg:node115-native-w3-tls-0320"),
            (548, -4, "got_reg:node115-native-w3-tls-0320"),
            (556, -4, "plt:_Unwind_Resume"),
        ],
    ),
    (
        "node115-fp-w6-storage-44699c0",
        "db_home_evm_bundle_guard",
        [
            (59, -4, "reg:node115-sysroot-storage-shard-1696d50"),
            (71, -4, "drr:vtable_str:node115-ser-w14-43cd070"),
            (78, -4, "ro:empty_prefix"),
            (100, -4, "got_reg:node115-std-1680500"),
            (181, -4, "ro:evm_state"),
            (197, -4, "got_reg:node115-std-167fa70"),
            (234, -4, "reg:node115-sysroot-storage-shard-43cd5b0"),
            (261, -4, "got_reg:node115-native-w3-tls-0320"),
            (280, -4, "got_reg:node115-native-w3-tls-0320"),
            (302, -4, "ro:display_err_cgu2"),
            (309, -4, "drr:vtable_unit:node115-sysroot-storage-shard-43ccf40"),
            (316, -4, "drr:loc_string:node115-ser-w14-43cd070"),
            (332, -4, "got_reg:node115-std-1680c30"),
            (341, -4, "ro:display_err_cgu2"),
            (348, -4, "drr:vtable_unit:node115-sysroot-storage-shard-43ccf40"),
            (355, -4, "drr:loc_string:node115-ser-w14-43cd070"),
            (371, -4, "got_reg:node115-std-1680c30"),
            (392, -4, "got_reg:node115-native-w3-tls-0320"),
            (404, -4, "reg:node115-fp-storage-shard-44e5d80"),
            (416, -4, "ro:db_home_bundle_msg"),
            (423, -4, "drr:loc_db_home_85:0"),
            (434, -4, "got_reg:node115-std-1680e80"),
            (485, -4, "got_reg:node115-native-w3-tls-0320"),
            (524, -4, "got_reg:node115-native-w3-tls-0320"),
            (532, -4, "plt:_Unwind_Resume"),
        ],
    ),
    (
        "node115-fp-w6-storage-5a007c0",
        "db_home_exchange_rpc_guard",
        [
            (51, -4, "got_ext:global_chain"),
            (78, -4, "reg:node115-sysroot-storage-shard-1692890"),
            (90, -4, "drr:vtable_str:node115-ser-w14-59dbf00"),
            (97, -4, "ro:hl_data_db_hub"),
            (113, -4, "got_reg:node115-std-1680500"),
            (137, -4, "reg:node115-sysroot-storage-shard-1696d50"),
            (149, -4, "drr:vtable_str:node115-ser-w14-59dbf00"),
            (156, -4, "ro:empty_prefix"),
            (172, -4, "got_reg:node115-std-1680500"),
            (258, -4, "drr:vtable_str:node115-ser-w14-59dbf00"),
            (270, -4, "ro:exchange"),
            (286, -4, "got_reg:node115-std-167fa70"),
            (323, -4, "reg:node115-sysroot-storage-shard-59dbff0"),
            (350, -4, "got_reg:node115-native-w3-tls-0320"),
            (408, -4, "ro:rpc"),
            (424, -4, "got_reg:node115-std-167fa70"),
            (457, -4, "reg:node115-sysroot-storage-shard-59dbff0"),
            (484, -4, "got_reg:node115-native-w3-tls-0320"),
            (505, -4, "got_reg:node115-native-w3-tls-0320"),
            (527, -4, "ro:display_err_cgu3"),
            (534, -4, "drr:vtable_unit:node115-sysroot-storage-shard-59dbc20"),
            (541, -4, "drr:loc_string:node115-ser-w14-59dbf00"),
            (557, -4, "got_reg:node115-std-1680c30"),
            (569, -4, "ro:display_err_cgu3"),
            (576, -4, "drr:vtable_unit:node115-sysroot-storage-shard-59dbc20"),
            (583, -4, "drr:loc_string:node115-ser-w14-59dbf00"),
            (599, -4, "got_reg:node115-std-1680c30"),
            (627, -4, "drr:vtable:node115-rsc-1692c30"),
            (634, -4, "drr:loc_once:node115-rsc-1692c30"),
            (650, -4, "got_reg:node115-std-5c87d50"),
            (674, -4, "got_reg:node115-native-w3-tls-0320"),
            (691, -4, "reg:node115-fp-storage-shard-5aa7780"),
            (703, -4, "ro:db_home_bundle_msg"),
            (710, -4, "drr:loc_db_home_85:1"),
            (721, -4, "got_reg:node115-std-1680e80"),
            (792, -4, "got_reg:node115-native-w3-tls-0320"),
            (813, -4, "got_reg:node115-native-w3-tls-0320"),
            (821, -4, "plt:_Unwind_Resume"),
        ],
    ),
    (
        "node115-fp-storage-shard-1696b90",
        "rocksdb_shard_checkpoint_marker",
        [
            (71, -4, "drr:vtable_str:node115-ser-w14-1696aa0"),
            (90, -4, "drr:shard_names_table"),
            (101, -4, "ro:shard_len_table"),
            (116, -4, "got_reg:node115-std-167fa70"),
            (166, -4, "got_reg:node115-sysroot-storage-shard-141d8f0"),
            (183, -4, "reg:node115-sysroot-storage-shard-15ebba0"),
            (200, -4, "reg:node115-sysroot-storage-shard-155c6e0"),
            (212, -4, "ro:checkpoint_complete"),
            (226, -4, "got_reg:node115-thinlto-141e3a0"),
            (249, -4, "got_reg:node115-native-w3-tls-0320"),
            (268, -4, "got_reg:node115-native-w3-tls-0320"),
            (289, -4, "ro:display_err_shard"),
            (296, -4, "drr:vtable_unit:node115-sysroot-storage-shard-1696970"),
            (303, -4, "drr:loc_string:node115-ser-w14-1696aa0"),
            (319, -4, "got_reg:node115-std-1680c30"),
            (347, -4, "got_reg:node115-native-w3-tls-0320"),
            (391, -4, "got_reg:node115-native-w3-tls-0320"),
            (399, -4, "plt:_Unwind_Resume"),
        ],
    ),
    (
        "node115-fp-storage-hub-1500a60",
        "path_exists_check",
        [
            (31, -4, "got_reg:node115-thinlto-5c9c810"),
            (92, -4, "got_sym:memcpy"),
            (116, -4, "reg:node115-w20-unattributed-a-150c590"),
            (148, -4, "got_reg:node115-thinlto-5c9c810"),
            (171, 20, "data_ext:once_lock"),
            (208, -4, "data_ext:once_lock"),
            (228, 20, "data_ext:once_lock"),
            (235, -4, "drr:vtable:node115-btree-once-w12-1568980"),
            (242, -4, "drr:loc_once:node115-btree-once-w12-1568980"),
            (258, -4, "got_reg:node115-std-5c87d50"),
            (273, -4, "reg:node115-w20-unattributed-a-150c590"),
            (281, -4, "plt:_Unwind_Resume"),
            (287, -4, "got_reg:node115-std-1680cab"),
        ],
    ),
    (
        "node115-fp-storage-checkpoint-1500d20",
        "path_exists_check",
        [
            (31, -4, "got_reg:node115-thinlto-5c9c810"),
            (92, -4, "got_sym:memcpy"),
            (116, -4, "reg:node115-w20-unattributed-a-150c590"),
            (148, -4, "got_reg:node115-thinlto-5c9c810"),
            (171, 20, "data_ext:once_lock"),
            (208, -4, "data_ext:once_lock"),
            (228, 20, "data_ext:once_lock"),
            (235, -4, "drr:vtable:node115-btree-once-w12-1568980"),
            (242, -4, "drr:loc_once:node115-btree-once-w12-1568980"),
            (258, -4, "got_reg:node115-std-5c87d50"),
            (273, -4, "reg:node115-w20-unattributed-a-150c590"),
            (281, -4, "plt:_Unwind_Resume"),
            (287, -4, "got_reg:node115-std-1680cab"),
        ],
    ),
    (
        "node115-fp-storage-block-26990d0",
        "block_table_key",
        [
            (21, -4, "reg:node115-fp-storage-reader-2697f20"),
            (32, -4, "got_reg:node115-native-w3-tls-0315"),
            (107, -4, "reg:node115-sysroot-storage-block-231fef0"),
            (130, -4, "got_reg:node115-native-w3-tls-0320"),
            (146, -4, "got_reg:node115-native-w3-tls-0320"),
            (172, -4, "got_reg:node115-std-141e264"),
            (187, -4, "reg:node115-sysroot-storage-block-26a9b50"),
            (195, -4, "plt:_Unwind_Resume"),
            (216, -4, "plt:_Unwind_Resume"),
            (229, -4, "got_reg:node115-native-w3-tls-0320"),
            (237, -4, "plt:_Unwind_Resume"),
        ],
    ),
    (
        "node115-fp-storage-checkpoint-hash-3c29090",
        "evm_checkpoint_hash_batch",
        [
            (32, -4, "got_reg:node115-native-w3-tls-0315"),
            (99, -4, "got_reg:node115-native-w3-tls-0315"),
            (245, -4, "reg:node115-sysroot-storage-checkpoint-hash-3d9e820"),
            (255, -4, "got_reg:node115-native-w3-tls-0320"),
            (310, -4, "got_reg:node115-std-141e264"),
            (330, -4, "got_reg:node115-std-141e264"),
            (345, -4, "reg:node115-sysroot-storage-checkpoint-hash-3d102b0"),
            (353, -4, "plt:_Unwind_Resume"),
            (372, -4, "got_reg:node115-native-w3-tls-0320"),
            (380, -4, "plt:_Unwind_Resume"),
        ],
    ),
    (
        "node115-fp-storage-checkpoint-hash-3c29210",
        "evm_checkpoint_hash_batch",
        [
            (29, -4, "got_reg:node115-native-w3-tls-0315"),
            (95, -4, "got_reg:node115-std-141e264"),
            (115, -4, "got_reg:node115-native-w3-tls-0315"),
            (142, -4, "got_sym:memcpy"),
            (203, -4, "reg:node115-sysroot-storage-checkpoint-hash-3d9e820"),
            (219, -4, "got_reg:node115-native-w3-tls-0320"),
            (238, -4, "got_reg:node115-native-w3-tls-0320"),
            (262, -4, "drr:loc_revm_bytecode_342"),
            (273, -4, "got_reg:node115-std-16817e0"),
            (291, -4, "got_reg:node115-std-141e264"),
            (312, -4, "reg:node115-sysroot-storage-checkpoint-hash-3d102b0"),
            (320, -4, "plt:_Unwind_Resume"),
            (339, -4, "got_reg:node115-native-w3-tls-0320"),
            (347, -4, "plt:_Unwind_Resume"),
        ],
    ),
    (
        "node115-fp-storage-checkpoint-hash-3c29370",
        "evm_checkpoint_hash_batch",
        [
            (48, -4, "got_reg:node115-native-w3-tls-0315"),
            (122, -4, "reg:node115-w4-thinlto-vendored-crates-43bee90"),
            (187, -4, "reg:node115-sysroot-storage-checkpoint-hash-3d9e820"),
            (203, -4, "got_reg:node115-native-w3-tls-0320"),
            (226, -4, "got_reg:node115-native-w3-tls-0320"),
            (260, -4, "got_reg:node115-std-141e264"),
            (273, -4, "reg:node115-sysroot-storage-checkpoint-hash-3d102b0"),
            (281, -4, "plt:_Unwind_Resume"),
            (300, -4, "got_reg:node115-native-w3-tls-0320"),
            (308, -4, "plt:_Unwind_Resume"),
        ],
    ),
    (
        "node115-fp-storage-checkpoint-59ff960",
        "checkpoint_home_dir",
        [
            (35, -4, "reg:node115-fp-storage-checkpoint-5a2edc0"),
            (47, -4, "ro:checkpoint"),
            (54, -4, "got_reg:node115-thinlto-141e3a0"),
            (82, -4, "reg:node115-abci-state-diagnostic-string-59dbfb0"),
            (104, -4, "got_reg:node115-std-1689420"),
            (116, -4, "ro:slash"),
            (150, -4, "got_reg:node115-native-w3-tls-0320"),
            (186, -4, "got_reg:node115-native-w3-tls-0320"),
            (194, -4, "plt:_Unwind_Resume"),
        ],
    ),
    (
        "node115-fp-storage-checkpoint-5a2edc0",
        "checkpoint_home_display",
        [
            (22, -4, "reg:node115-sysroot-storage-shard-1696d50"),
            (41, -4, "ro:empty_prefix"),
            (52, -4, "got_reg:node115-std-1680500"),
        ],
    ),
    (
        "node115-fp-storage-checkpoint-44dbed0",
        "checkpoint_home_display",
        [
            (22, -4, "reg:node115-sysroot-storage-shard-1696d50"),
            (41, -4, "ro:empty_prefix"),
            (52, -4, "got_reg:node115-std-1680500"),
        ],
    ),
    (
        "node115-fp-storage-reader-2697f20",
        "block_reader_dynamic_prefix",
        [
            (32, -4, "got_reg:node115-native-w3-tls-0315"),
            (69, -4, "got_sym:memcpy"),
            (154, -4, "reg:node115-sysroot-storage-block-231fef0"),
            (173, -4, "got_reg:node115-native-w3-tls-0320"),
            (199, -4, "got_reg:node115-std-141e264"),
            (212, -4, "reg:node115-sysroot-storage-block-26a9b50"),
            (220, -4, "plt:_Unwind_Resume"),
        ],
    ),
    (
        "node115-fp-storage-index-232e7d0",
        "evm_archive_index_tables",
        [
            (37, -4, "got_reg:node115-native-w3-tls-0315"),
            (64, -4, "got_sym:memcpy"),
            (155, -4, "got_reg:node115-native-w3-tls-0315"),
            (182, -4, "got_sym:memcpy"),
            (283, -4, "got_reg:node115-native-w3-tls-0315"),
            (310, -4, "got_sym:memcpy"),
            (461, -4, "got_reg:node115-std-141e264"),
            (475, -4, "got_reg:node115-std-141e264"),
            (491, -4, "got_reg:node115-std-141e264"),
            (506, -4, "reg:node115-rust-core-storage-index-22fc9b0"),
            (519, -4, "reg:node115-rust-core-storage-index-22fc9b0"),
            (527, -4, "plt:_Unwind_Resume"),
            (533, -4, "got_reg:node115-std-1680cab"),
        ],
    ),
    (
        "node115-fp-storage-current-38c2e00",
        "current_evm_snapshot_hash",
        [
            (67, 20, "data_ext:once_lock"),
            (97, -4, "got_sym:memcpy"),
            (161, -4, "got_reg:node115-ovf-vendor-160bee0"),
            (194, -4, "ro:blake3_iv"),
            (206, 12, "ro:blake3_iv"),
            (323, -4, "got_reg:node115-blake3-update-160b3a0"),
            (352, -4, "got_reg:node115-ovf-vendor-160bcd0"),
            (395, -4, "ro:blake3_iv"),
            (407, 12, "ro:blake3_iv"),
            (587, -4, "ro:blake3_iv"),
            (599, 12, "ro:blake3_iv"),
            (786, -4, "reg:node115-fp-w9-storage-1692ca0"),
            (802, -4, "got_reg:node115-std-141e264"),
            (821, -4, "got_reg:node115-fp-w6-storage-1692ff0"),
            (858, -4, "got_reg:node115-native-w3-tls-0315"),
            (885, -4, "got_sym:memcpy"),
            (915, -4, "reg:node115-fp-storage-current-38c2580"),
            (956, -4, "data_ext:once_lock"),
            (987, 20, "data_ext:once_lock"),
            (994, -4, "drr:vtable:node115-btree-once-w12-1568980"),
            (1001, -4, "drr:loc_once:node115-btree-once-w12-1568980"),
            (1020, -4, "got_reg:node115-std-5c87d50"),
            (1039, -4, "got_reg:node115-std-141e264"),
            (1061, -4, "got_reg:node115-native-w3-tls-0320"),
            (1069, -4, "plt:_Unwind_Resume"),
        ],
    ),
]


class ElfIndex:
    def __init__(self, elf_bytes: bytes, windows_by_id: dict[str, dict]) -> None:
        self.elf = elf_bytes
        self.windows_by_id = windows_by_id
        self.secs = self._parse_sections()
        self.rela_dyn = self._parse_rela(".rela.dyn")
        self.rela_plt = self._parse_rela(".rela.plt")
        self.dyn_syms = self._parse_dynsym()
        self._cache: dict[str, int] = {}

    def _parse_sections(self) -> dict[str, tuple[int, int, int]]:
        e_shoff = struct.unpack_from("<Q", self.elf, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", self.elf, 58)
        shstr_off = struct.unpack_from("<Q", self.elf, e_shoff + e_shstrndx * e_shentsize + 24)[0]
        secs: dict[str, tuple[int, int, int]] = {}
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            sh_name, _sh_type, _sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", self.elf, off)
            end = self.elf.index(b"\0", shstr_off + sh_name)
            name = self.elf[shstr_off + sh_name : end].decode("ascii", errors="replace")
            secs[name] = (sh_addr, sh_offset, sh_size)
        return secs

    def _parse_dynsym(self) -> list[str]:
        _a, sym_o, sym_sz = self.secs[".dynsym"]
        _sa, str_o, _str_sz = self.secs[".dynstr"]
        names: list[str] = []
        for p in range(sym_o, sym_o + sym_sz, 24):
            st_name = struct.unpack_from("<I", self.elf, p)[0]
            end = self.elf.index(b"\0", str_o + st_name)
            names.append(self.elf[str_o + st_name : end].decode("ascii", errors="replace"))
        return names

    def _parse_rela(self, sec_name: str) -> dict[int, tuple[int, int, int]]:
        _a, o, sz = self.secs[sec_name]
        out: dict[int, tuple[int, int, int]] = {}
        for p in range(o, o + sz, 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", self.elf, p)
            out[r_off] = (r_info & 0xFFFFFFFF, r_info >> 32, r_add)
        return out

    def va_to_off(self, va: int) -> int:
        for _n, (a, o, s) in self.secs.items():
            if o and a <= va < a + s:
                return o + (va - a)
        raise KeyError(f"VA {hex(va)} not mapped to any file-backed section")

    def sec_of(self, va: int) -> str:
        for n, (a, _o, s) in self.secs.items():
            if n and a <= va < a + s:
                return n
        return "?"

    def rodata_bytes(self) -> tuple[int, bytes]:
        a, o, s = self.secs[".rodata"]
        return a, self.elf[o : o + s]

    def resolve_rodata_unique(self, needle: bytes) -> int:
        ro_a, ro = self.rodata_bytes()
        idx = ro.find(needle)
        if idx < 0:
            raise ValueError(f"Needle not found in .rodata: {needle[:24]!r}")
        if ro.find(needle, idx + 1) >= 0:
            raise ValueError(f"Needle not unique in .rodata: {needle[:24]!r}")
        return ro_a + idx

    def resolve_jt(self, win_start: int, case_offsets: list[int]) -> int:
        ro_a, ro = self.rodata_bytes()
        n = len(case_offsets)
        deltas = [case_offsets[i] - case_offsets[0] for i in range(n)]
        matches: list[int] = []
        # Scan 4-byte aligned offsets in .rodata for exact jump-table deltas + exact base match
        for pos in range(0, len(ro) - 4 * n + 1, 4):
            jt_va = ro_a + pos
            e0 = struct.unpack_from("<i", ro, pos)[0]
            if jt_va + e0 != win_start + case_offsets[0]:
                continue
            vals = struct.unpack_from(f"<{n}i", ro, pos)
            if all(vals[i] - e0 == deltas[i] for i in range(n)):
                matches.append(jt_va)
        if len(matches) != 1:
            raise ValueError(f"Expected unique jump table for {hex(win_start)}, got {len(matches)}")
        return matches[0]

    def resolve_plt_sym(self, sym_name: str) -> int:
        got_vas = [
            r_off
            for r_off, (_rt, sym_idx, _add) in self.rela_plt.items()
            if sym_idx < len(self.dyn_syms) and self.dyn_syms[sym_idx] == sym_name
        ]
        if len(got_vas) != 1:
            raise ValueError(f"Expected unique .rela.plt slot for {sym_name}, got {len(got_vas)}")
        got_va = got_vas[0]
        plt_a, plt_o, plt_sz = self.secs[".plt"]
        hits: list[int] = []
        for p in range(plt_o + 16, plt_o + plt_sz, 16):
            va = plt_a + (p - plt_o)
            if self.elf[p : p + 2] == b"\xff\x25":
                disp = struct.unpack_from("<i", self.elf, p + 2)[0]
                if va + 6 + disp == got_va:
                    hits.append(va)
        if len(hits) != 1:
            raise ValueError(f"Expected unique .plt stub for {sym_name}, got {len(hits)}")
        return hits[0]

    def resolve_got_sym(self, sym_name: str) -> int:
        got_a, _go, got_sz = self.secs[".got"]
        hits = [
            r_off
            for r_off, (rt, sym_idx, _add) in self.rela_dyn.items()
            if got_a <= r_off < got_a + got_sz
            and rt == 6
            and sym_idx < len(self.dyn_syms)
            and self.dyn_syms[sym_idx] == sym_name
        ]
        if len(hits) != 1:
            raise ValueError(f"Expected unique .got GLOB_DAT for {sym_name}, got {len(hits)}")
        return hits[0]

    def resolve_got_for_target(self, target_va: int) -> int:
        got_a, _go, got_sz = self.secs[".got"]
        hits = [
            r_off
            for r_off, (rt, _si, add) in self.rela_dyn.items()
            if got_a <= r_off < got_a + got_sz and rt == 8 and add == target_va
        ]
        if len(hits) != 1:
            raise ValueError(f"Expected unique .got RELATIVE slot for {hex(target_va)}, got {len(hits)}")
        return hits[0]

    def resolve_external_witness(
        self,
        witnesses: list[tuple[str, int]],
        expected_section: str,
        target_window_ids: set[str],
    ) -> int:
        resolved: list[int] = []
        for wid, off in witnesses:
            if wid in target_window_ids:
                raise AssertionError(f"Witness {wid} must not belong to target storage windows")
            w = self.windows_by_id[wid]
            if w["component"] == "storage":
                raise AssertionError(f"Witness {wid} must be external (non-storage)")
            ws = int(w["start"])
            wo = self.va_to_off(ws)
            disp = struct.unpack_from("<i", self.elf, wo + off)[0]
            tgt = ws + off + 4 + disp
            if self.sec_of(tgt) != expected_section:
                raise ValueError(f"Witness {wid}+{off} resolved to {self.sec_of(tgt)}, expected {expected_section}")
            resolved.append(tgt)
        if len(set(resolved)) != 1:
            raise ValueError(f"External witnesses disagreed: {[hex(x) for x in resolved]}")
        return resolved[0]

    def resolve_drr_vtable(self, method_va: int, size: int, align: int, drop_is_zero: bool) -> int:
        drr_a, _o, drr_sz = self.secs[".data.rel.ro"]
        hits: list[int] = []
        for r_off, (rt, _si, add) in self.rela_dyn.items():
            if rt != 8 or add != method_va:
                continue
            vt_va = r_off - 24
            if not (drr_a <= vt_va < drr_a + drr_sz - 32):
                continue
            vo = self.va_to_off(vt_va)
            w0, w1, w2 = struct.unpack_from("<QQQ", self.elf, vo)
            if w1 != size or w2 != align:
                continue
            if drop_is_zero:
                if w0 != 0 or vt_va in self.rela_dyn:
                    continue
            else:
                if vt_va not in self.rela_dyn:
                    continue
            hits.append(vt_va)
        if len(hits) != 1:
            raise ValueError(f"Expected unique vtable for method {hex(method_va)}, got {len(hits)}")
        return hits[0]

    def verify_location_at(self, loc_va: int, file_bytes: bytes, line: int, col: int) -> None:
        if loc_va not in self.rela_dyn:
            raise ValueError(f"Location at {hex(loc_va)} missing .rela.dyn file pointer")
        rt, _si, str_va = self.rela_dyn[loc_va]
        if rt != 8:
            raise ValueError(f"Location at {hex(loc_va)} has unexpected reloc type {rt}")
        lo = self.va_to_off(loc_va)
        slen, lc = struct.unpack_from("<QQ", self.elf, lo + 8)
        if slen != len(file_bytes) or lc != ((col << 32) | line):
            raise ValueError(f"Location mismatch at {hex(loc_va)}: len={slen} line={lc & 0xffffffff} col={lc >> 32}")
        so = self.va_to_off(str_va)
        if self.elf[so : so + slen] != file_bytes:
            raise ValueError(f"Location path mismatch at {hex(loc_va)}")

    def resolve_drr_locations(self, file_bytes: bytes, line: int, col: int, expected_count: int) -> list[int]:
        drr_a, _o, drr_sz = self.secs[".data.rel.ro"]
        ro_a, ro = self.rodata_bytes()
        str_vas: set[int] = set()
        pos = 0
        while True:
            idx = ro.find(file_bytes, pos)
            if idx < 0:
                break
            str_vas.add(ro_a + idx)
            pos = idx + 1
        hits: list[int] = []
        for r_off, (rt, _si, add) in self.rela_dyn.items():
            if rt == 8 and add in str_vas and drr_a <= r_off <= drr_a + drr_sz - 24:
                lo = self.va_to_off(r_off)
                slen, lc = struct.unpack_from("<QQ", self.elf, lo + 8)
                if slen == len(file_bytes) and lc == ((col << 32) | line):
                    hits.append(r_off)
        hits.sort()
        if len(hits) != expected_count:
            raise ValueError(f"Expected {expected_count} Locations for {file_bytes!r}:{line}:{col}, got {len(hits)}")
        return hits

    def resolve_drr_str_slice(self, first_prefix: bytes, first_len: int, second_len: int, expected_count: int) -> list[int]:
        drr_a, _o, drr_sz = self.secs[".data.rel.ro"]
        ro_a, ro = self.rodata_bytes()
        str_vas: set[int] = set()
        pos = 0
        while True:
            idx = ro.find(first_prefix, pos)
            if idx < 0:
                break
            str_vas.add(ro_a + idx)
            pos = idx + 1
        hits: list[int] = []
        for r_off, (rt, _si, add) in self.rela_dyn.items():
            if rt == 8 and add in str_vas and drr_a <= r_off <= drr_a + drr_sz - 32:
                o = self.va_to_off(r_off)
                l0 = struct.unpack_from("<Q", self.elf, o + 8)[0]
                l1 = struct.unpack_from("<Q", self.elf, o + 24)[0]
                if l0 == first_len and l1 == second_len and (r_off + 16) in self.rela_dyn:
                    hits.append(r_off)
        hits.sort()
        if len(hits) != expected_count:
            raise ValueError(f"Expected {expected_count} &[&str] slices, got {len(hits)}")
        return hits

    def resolve_drr_ptr_table(self, target_vas: list[int]) -> int:
        drr_a, _o, drr_sz = self.secs[".data.rel.ro"]
        hits: list[int] = []
        for r_off, (rt, _si, add) in self.rela_dyn.items():
            if rt == 8 and add == target_vas[0] and drr_a <= r_off <= drr_a + drr_sz - 8 * len(target_vas):
                if all(
                    (r_off + 8 * i) in self.rela_dyn
                    and self.rela_dyn[r_off + 8 * i][0] == 8
                    and self.rela_dyn[r_off + 8 * i][2] == target_vas[i]
                    for i in range(len(target_vas))
                ):
                    hits.append(r_off)
        if len(hits) != 1:
            raise ValueError(f"Expected unique pointer table in .data.rel.ro, got {len(hits)}")
        return hits[0]

    def resolve_key(self, key: str, target_window_ids: set[str]) -> int:
        if key in self._cache:
            return self._cache[key]

        if key.startswith("reg:"):
            wid = key[4:]
            val = int(self.windows_by_id[wid]["start"])
        elif key.startswith("plt:"):
            val = self.resolve_plt_sym(key[4:])
        elif key.startswith("got_sym:"):
            val = self.resolve_got_sym(key[8:])
        elif key == "got_reg:node115-std-1689420":
            # Two .got RELATIVE slots exist for node115-std-1689420; disambiguate via
            # external non-storage foundation witnesses and verify .rela.dyn addend match.
            target_va = int(self.windows_by_id["node115-std-1689420"]["start"])
            val = self.resolve_external_witness(
                [
                    ("node115-std-167cb20", 67),
                    ("node115-std-16817e0", 32),
                ],
                ".got",
                target_window_ids,
            )
            rt, _si, add = self.rela_dyn[val]
            if rt != 8 or add != target_va:
                raise ValueError(f"GOT slot {hex(val)} does not point to node115-std-1689420")
        elif key.startswith("got_reg:"):
            wid = key[8:]
            val = self.resolve_got_for_target(int(self.windows_by_id[wid]["start"]))
        elif key == "got_ext:global_chain":
            val = self.resolve_external_witness(
                [
                    ("node115-fp-foundation-restart-1562300", 10),
                    ("node115-constants-scheduled-factor-15474d0", 8),
                ],
                ".got",
                target_window_ids,
            )
            rt, _si, add = self.rela_dyn[val]
            if rt != 8 or self.sec_of(add) != ".data":
                raise ValueError(f"Unexpected .rela.dyn for global_chain GOT slot {hex(val)}")
        elif key == "data_ext:once_lock":
            val = self.resolve_external_witness(
                [
                    ("node115-fp-w5-abci-27604d0", 192),
                    ("node115-fp-rateconfig-57d32a0", 460),
                ],
                ".data",
                target_window_ids,
            )
            rt, _si, add = self.rela_dyn[val]
            if rt != 8 or self.sec_of(add) != ".text":
                raise ValueError(f"Unexpected .rela.dyn for once_lock {hex(val)}")
            state = struct.unpack_from("<Q", self.elf, self.va_to_off(val + 0x18))[0]
            if state != 3:
                raise ValueError(f"Expected OnceState::Incomplete (3) at +0x18, got {state}")
        elif key == "data_ext:once_lock_state":
            val = self.resolve_key("data_ext:once_lock", target_window_ids) + 0x18
        elif key.startswith("ro:"):
            val = self.resolve_rodata_unique(bytes.fromhex(RODATA_UNIQUE_HEX[key]))
        elif key.startswith("jt:"):
            wid = key[3:]
            val = self.resolve_jt(int(self.windows_by_id[wid]["start"]), INDEXED_ARTIFACT_JT_CASES)
        elif key.startswith("drr:indexed_artifact_fields:"):
            idx = int(key.rsplit(":", 1)[1])
            matches = self.resolve_drr_str_slice(b"NodeMetadataVisorMetadataHotfixMetadata", 12, 13, 2)
            val = matches[idx]
        elif key.startswith("drr:vtable:"):
            wid = key.split(":", 2)[2]
            val = self.resolve_drr_vtable(int(self.windows_by_id[wid]["start"]), 8, 8, drop_is_zero=True)
        elif key.startswith("drr:vtable_str:"):
            wid = key.split(":", 2)[2]
            val = self.resolve_drr_vtable(int(self.windows_by_id[wid]["start"]), 24, 8, drop_is_zero=False)
        elif key.startswith("drr:vtable_unit:"):
            wid = key.split(":", 2)[2]
            val = self.resolve_drr_vtable(int(self.windows_by_id[wid]["start"]), 0, 1, drop_is_zero=True)
        elif key.startswith("drr:loc_once:"):
            wid = key.split(":", 2)[2]
            vt = self.resolve_key(f"drr:vtable:{wid}", target_window_ids)
            val = vt + 0x28
            self.verify_location_at(
                val,
                b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs",
                219,
                20,
            )
        elif key.startswith("drr:loc_string:"):
            wid = key.split(":", 2)[2]
            vt = self.resolve_key(f"drr:vtable_str:{wid}", target_window_ids)
            val = vt + 0x30
            self.verify_location_at(
                val,
                b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/string.rs",
                2916,
                14,
            )
        elif key.startswith("drr:loc_db_home_85:"):
            idx = int(key.rsplit(":", 1)[1])
            matches = self.resolve_drr_locations(b"db/src/db_home.rs", 85, 13, 2)
            val = matches[idx]
        elif key == "drr:loc_revm_bytecode_342":
            matches = self.resolve_drr_locations(
                b"/home/ubuntu/hl/code_Mainnet/z_vendor/revm-bytecode/src/bytecode/mod.rs",
                342,
                25,
                6,
            )
            # Disambiguate the evm_db CGU copy via its immediately preceding Location (l1/src/evm/evm_db.rs).
            filtered: list[int] = []
            for m in matches:
                prev = m - 24
                if prev in self.rela_dyn:
                    rt, _si, pstr = self.rela_dyn[prev]
                    if rt == 8 and self.sec_of(pstr) == ".rodata":
                        po = self.va_to_off(pstr)
                        plen = struct.unpack_from("<Q", self.elf, self.va_to_off(prev) + 8)[0]
                        if self.elf[po : po + plen] == b"l1/src/evm/evm_db.rs":
                            filtered.append(m)
            if len(filtered) != 1:
                raise ValueError(f"Expected unique evm_db-adjacent revm-bytecode Location, got {len(filtered)}")
            val = filtered[0]
        elif key == "drr:shard_names_table":
            vas = [
                self.resolve_key("ro:exchange", target_window_ids),
                self.resolve_key("ro:rpc", target_window_ids),
                self.resolve_key("ro:evm_state", target_window_ids),
            ]
            val = self.resolve_drr_ptr_table(vas)
        else:
            raise KeyError(f"Unknown target key: {key}")

        self._cache[key] = val
        return val


def _prior_source(win: dict) -> dict:
    src = win.get("source", {})
    if "prior_candidate" in win and PACKET_NAME in str(src.get("path", "")):
        return win["prior_candidate"]["source"]
    return src


def load_source_body(repo_root: Path, win: dict) -> bytes:
    src = _prior_source(win)
    p = repo_root / src["path"]
    length = int(win["end"]) - int(win["start"])
    off = int(src.get("offset", 0))
    enc = src["encoding"]
    if enc == "binary":
        data = p.read_bytes()[off : off + length]
    elif enc == "hex":
        raw = bytes.fromhex(p.read_text().strip())
        data = raw[off : off + length]
    else:
        raise ValueError(f"Unsupported source encoding: {enc}")
    if len(data) != length:
        raise ValueError(f"Source length mismatch for {win['id']}: {len(data)} != {length}")
    if hashlib.sha256(data).hexdigest() != src["body_sha256"]:
        raise ValueError(f"Source sha256 mismatch for {win['id']}")
    return data


def build_packet(repo_root: Path) -> tuple[bytes, dict]:
    target_path = repo_root / "artifacts/node/115/hl-node"
    elf_bytes = target_path.read_bytes()
    actual_sha = hashlib.sha256(elf_bytes).hexdigest()
    if actual_sha != TARGET_SHA256:
        raise RuntimeError(f"Target SHA-256 mismatch: {actual_sha} != {TARGET_SHA256}")

    tools_dir = str(repo_root / "tools")
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    import byte_progress

    bw = byte_progress.load_registry(repo_root)
    windows_by_id = {w["id"]: w for w in bw["windows"]}
    target_window_ids = {wid for wid, _, _ in WINDOW_SPECS}

    idx = ElfIndex(elf_bytes, windows_by_id)

    placed_chunks: list[bytes] = []
    records: list[dict] = []
    placed_offset = 0
    total_prior_raw = 0
    total_placed_raw = 0
    total_bytes = 0
    total_relocs = 0

    neg_shift_8_rejected = 0
    neg_jt_shift_4_rejected = 0
    neg_bitflip_rejected = 0
    neg_reversal_ok = 0

    for wid, category, reloc_specs in WINDOW_SPECS:
        w = windows_by_id[wid]
        start = int(w["start"])
        end = int(w["end"])
        length = end - start
        src_bytes = load_source_body(repo_root, w)

        # Independently resolve and patch every relocation without reading target bytes
        buf = bytearray(src_bytes)
        placed_relocs: list[dict] = []
        for off, addend, tkey in reloc_specs:
            target_va = idx.resolve_key(tkey, target_window_ids)
            disp = target_va + addend - (start + off)
            struct.pack_into("<i", buf, off, disp)
            placed_relocs.append(
                {
                    "offset": off,
                    "addend": addend,
                    "target_key": tkey,
                    "resolved_va": hex(target_va),
                }
            )
        placed_bytes = bytes(buf)

        # Now compare placed bytes against target window bytes
        t_off = idx.va_to_off(start)
        target_bytes = elf_bytes[t_off : t_off + length]
        if hashlib.sha256(target_bytes).hexdigest() != w["target_body_sha256"]:
            raise RuntimeError(f"Target window sha256 mismatch for {wid}")

        prior_raw = sum(1 for a, b in zip(src_bytes, target_bytes) if a == b)
        placed_raw = sum(1 for a, b in zip(placed_bytes, target_bytes) if a == b)
        raw_equal = placed_bytes == target_bytes
        if not raw_equal:
            diffs = [i for i, (a, b) in enumerate(zip(placed_bytes, target_bytes)) if a != b]
            raise RuntimeError(f"Window {wid} not 100% raw-equal: {len(diffs)} diffs at {diffs[:16]}")

        # Negative controls:
        # 1. +8B shift on every relocation must break raw equality
        for off, addend, tkey in reloc_specs:
            mut = bytearray(placed_bytes)
            target_va = idx.resolve_key(tkey, target_window_ids)
            struct.pack_into("<i", mut, off, (target_va + 8) + addend - (start + off))
            if bytes(mut) != target_bytes:
                neg_shift_8_rejected += 1
            if tkey.startswith("jt:"):
                mut_jt = bytearray(placed_bytes)
                struct.pack_into("<i", mut_jt, off, (target_va + 4) + addend - (start + off))
                if bytes(mut_jt) != target_bytes:
                    neg_jt_shift_4_rejected += 1

        # 2. 1-bit flip in body must break raw equality
        mut_bit = bytearray(placed_bytes)
        mut_bit[0] ^= 0x01
        if bytes(mut_bit) != target_bytes:
            neg_bitflip_rejected += 1

        # 3. Reversal back to source bytes must match prior_candidate source.body_sha256
        rev = bytearray(placed_bytes)
        for off, _addend, _tkey in reloc_specs:
            rev[off : off + 4] = src_bytes[off : off + 4]
        if hashlib.sha256(bytes(rev)).hexdigest() == _prior_source(w)["body_sha256"]:
            neg_reversal_ok += 1

        records.append(
            {
                "id": wid,
                "label": w["label"],
                "category": category,
                "start": hex(start),
                "end": hex(end),
                "length": length,
                "placed_offset": placed_offset,
                "prior_raw_equal_bytes": prior_raw,
                "placed_raw_equal_bytes": placed_raw,
                "gain_bytes": placed_raw - prior_raw,
                "target_body_sha256": w["target_body_sha256"],
                "placed_body_sha256": hashlib.sha256(placed_bytes).hexdigest(),
                "raw_equal": raw_equal,
                "relocations_placed": placed_relocs,
            }
        )
        placed_chunks.append(placed_bytes)
        placed_offset += length
        total_prior_raw += prior_raw
        total_placed_raw += placed_raw
        total_bytes += length
        total_relocs += len(reloc_specs)

    placed_bin = b"".join(placed_chunks)
    jt_total = sum(1 for _, _, rs in WINDOW_SPECS for _, _, tk in rs if tk.startswith("jt:"))
    comparison = {
        "packet": PACKET_NAME,
        "component": "storage",
        "issue": "#3910",
        "target": "artifacts/node/115/hl-node",
        "target_sha256": TARGET_SHA256,
        "windows_total": len(records),
        "windows_raw_equal": sum(1 for r in records if r["raw_equal"]),
        "bytes_total": total_bytes,
        "prior_raw_equal_bytes": total_prior_raw,
        "placed_raw_equal_bytes": total_placed_raw,
        "raw_equal_gain_bytes": total_placed_raw - total_prior_raw,
        "relocations_placed_total": total_relocs,
        "placed_bin_sha256": hashlib.sha256(placed_bin).hexdigest(),
        "negative_controls": {
            "reloc_shift_plus_8_rejected": neg_shift_8_rejected,
            "reloc_shift_plus_8_total": total_relocs,
            "jt_shift_plus_4_rejected": neg_jt_shift_4_rejected,
            "jt_shift_plus_4_total": jt_total,
            "body_bitflip_rejected": neg_bitflip_rejected,
            "body_bitflip_total": len(records),
            "reversal_to_prior_source_ok": neg_reversal_ok,
            "reversal_to_prior_source_total": len(records),
        },
        "records": records,
    }
    return placed_bin, comparison


def write_manifest(packet_dir: Path) -> None:
    files = sorted(
        p.name
        for p in packet_dir.iterdir()
        if p.is_file() and p.name != "MANIFEST.sha256" and not p.name.startswith(".")
    )
    lines = [f"{hashlib.sha256((packet_dir / name).read_bytes()).hexdigest()}  {name}\n" for name in files]
    (packet_dir / "MANIFEST.sha256").write_text("".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--write", action="store_true", help="Write placed.bin, comparison.json, and MANIFEST.sha256")
    parser.add_argument("--verify", action="store_true", help="Verify committed outputs match fresh zero-peeking build")
    args = parser.parse_args()

    packet_dir = Path(__file__).resolve().parent
    repo_root = packet_dir.parents[2]
    placed_bin, comparison = build_packet(repo_root)
    comp_bytes = (json.dumps(comparison, indent=2) + "\n").encode("utf-8")

    nc = comparison["negative_controls"]
    assert nc["reloc_shift_plus_8_rejected"] == nc["reloc_shift_plus_8_total"]
    assert nc["jt_shift_plus_4_rejected"] == nc["jt_shift_plus_4_total"]
    assert nc["body_bitflip_rejected"] == nc["body_bitflip_total"]
    assert nc["reversal_to_prior_source_ok"] == nc["reversal_to_prior_source_total"]

    if args.write:
        (packet_dir / "placed.bin").write_bytes(placed_bin)
        (packet_dir / "comparison.json").write_bytes(comp_bytes)
        write_manifest(packet_dir)

    if args.verify or not args.write:
        if (packet_dir / "placed.bin").read_bytes() != placed_bin:
            print("FAIL: placed.bin differs from fresh rebuild", file=sys.stderr)
            return 1
        if (packet_dir / "comparison.json").read_bytes() != comp_bytes:
            print("FAIL: comparison.json differs from fresh rebuild", file=sys.stderr)
            return 1

    print(
        f"OK {PACKET_NAME}: {comparison['windows_raw_equal']}/{comparison['windows_total']} windows "
        f"100% raw-equal ({comparison['placed_raw_equal_bytes']}/{comparison['bytes_total']} B, "
        f"+{comparison['raw_equal_gain_bytes']} B, {comparison['relocations_placed_total']} relocs)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
