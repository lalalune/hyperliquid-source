#!/usr/bin/env python3
"""RE-002 #11363 node #115: Wave 5 Track B Part 5 (`consensus` #3926) data closure verifier (pure stdlib).

Static parsing only; never executes artifacts/node/115/hl-node.
Compiles clean `#![forbid(unsafe_code)]` Rust 1.95.0 probes (`src.rs` + 3 `loc_*.rs` probes)
for `x86_64-unknown-linux-gnu` twice from scratch in isolated offline temporary directories
(proving pass A == pass B determinism) with zero Cargo, zero crates.io dependencies, and
zero target byte transplantation.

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
SHARD_REL = "research/data-windows/data-closure-w5e-115.json"
RECORDS_REL = "research/work-items/RE-002-i11363-data-closure-w5e-115/records.json"
DATA_BIN_REL = "research/work-items/RE-002-i11363-data-closure-w5e-115/data.bin"
R_X86_64_RELATIVE = 8
SOURCE_KIND = (
    "rustc 1.95.0 compiled object from committed clean-room Wave 5e data probes "
    "(src.rs + loc_aws_name.rs + loc_indexmap_core.rs + loc_select_ok.rs, dual clean offline builds); "
    "jump-table block offsets verified against node #115; .data.rel.ro/.data slots zeroed with "
    ".rela.dyn R_X86_64_RELATIVE audit"
)
BOUNDARY_BASIS = (
    "Complete compiled input section placed by RIP-relative relocation of a "
    "consensus binary-inventory function or pointer reached from one"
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
    ("loc_aws_name", "loc_aws_name.rs", "aws_name.rs", "global_constants/src", (32, 213, 29)),
    ("loc_indexmap_core", "loc_indexmap_core.rs", "core.rs", "/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map", (62, 249, 25)),
    ("loc_select_ok", "loc_select_ok.rs", "select_ok.rs", "/home/ubuntu/hl/code_Mainnet/z_vendor/futures-util/src/future", (74, 38, 5)),
]

VT_CONFIG = [
    ('vt1_d0_s16_a8', 32, (24,), 16, 8),
    ('vt1_d0_s32_a1', 32, (24,), 32, 1),
    ('vt1_d0_s72_a8', 32, (24,), 72, 8),
    ('vt1_d0_s8_a8', 32, (24,), 8, 8),
    ('vt1_d1_s104_a8', 32, (0, 24), 104, 8),
    ('vt1_d1_s136_a8', 32, (0, 24), 136, 8),
    ('vt1_d1_s144_a8', 32, (0, 24), 144, 8),
    ('vt1_d1_s152_a8', 32, (0, 24), 152, 8),
    ('vt1_d1_s24_a8', 32, (0, 24), 24, 8),
    ('vt1_d1_s264_a8', 32, (0, 24), 264, 8),
    ('vt1_d1_s320_a8', 32, (0, 24), 320, 8),
    ('vt1_d1_s376_a8', 32, (0, 24), 376, 8),
    ('vt1_d1_s72_a8', 32, (0, 24), 72, 8),
    ('vt1_d1_s8_a8', 32, (0, 24), 8, 8),
    ('vt2_d0_s8_a8', 40, (24, 32), 8, 8),
]

PTR_SHAPE_CONFIG = [
    ('local_key', 8, (0,)),
    ('str_ptr_12', 96, (0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88)),
]

SHARD_SPECS = [
    (0x430c2a, 77, '.rodata', 'consensus', 'rodata_lit', '0x595c3a0',
     'format_args! template (0x430c2a)',
     dict(needle=b'\xc0\x16 @@ [committed_round: \xc0\x12] @ [final_until: \xc0\x1b] @ [self.execution_round: \xc0\x01]\x00')),
    (0x4318ef, 59, '.rodata', 'consensus', 'rodata_lit', '0x24b7920',
     'format_args! template (0x4318ef)',
     dict(needle=b'\xc07: running with wallet that is not a validator, address=\xc0\x00')),
    (0x43192a, 43, '.rodata', 'consensus', 'rodata_lit', '0x24b7920',
     'format_args! template (0x43192a)',
     dict(needle=b'\xc0\x10 @@ [public_ip: \xc0\x13] @ [abci_node_ip: \xc0\x01]\x00')),
    (0x432e8e, 26, '.rodata', 'consensus', 'rodata_lit', '0x4faef80',
     'NUL-terminated source path c"node/src/consensus/rpc.rs" (0x432e8e)',
     dict(needle=b'node/src/consensus/rpc.rs\x00')),
    (0x432ed3, 13, '.rodata', 'consensus', 'rodata_lit', '0x57e7100',
     'format_args! template (0x432ed3)',
     dict(needle=b'\nconsensus/\xc0\x00')),
    (0x434892, 63, '.rodata', 'consensus', 'rodata_lit', '0x24b7920',
     'format_args! template (0x434892)',
     dict(needle=b'<could not get public ip, not validating against abci state: \xc0\x00')),
    (0x435d5c, 6, '.rodata', 'consensus', 'rodata_lit', '0x4ec7ff0',
     'format_args! template (0x435d5c)',
     dict(needle=b'\xc0\x02..\xc0\x00')),
    (0x437bb6, 130, '.rodata', 'consensus', 'rodata_lit', '0x2e098e0',
     'format_args! template (0x437bb6)',
     dict(needle=b'\xc0\x12 @@ [after_round: \xc0\x17] @ [until_block_hash: \xc0\x1a] @ [lowest_parent_round: \xc0\x16] @ [request_reasons: \xc0\x1b] @ [blocks_and_txs.len(): \xc0\x01]\x00')),
    (0x437ed9, 73, '.rodata', 'consensus', 'rodata_lit', '0x595fd20',
     'format_args! template (0x437ed9)',
     dict(needle=b'2observed qc for newer hardfork, crashing. current=\xc0\x0b, observed=\xc0\x05, qc=\xc0\x00')),
    (0x437f22, 111, '.rodata', 'consensus', 'rodata_lit', '0x59d6b80',
     'format_args! template (0x437f22)',
     dict(needle=b'\xc0\x11 @@ [block_hash: \xc0\x0c] @ [round: \xc0\x0f] @ [proposer: \xc0\x18] @ [expected_proposer: \xc0\x1d] @ [validator_set_is_final: \xc0\x01]\x00')),
    (0x438db3, 121, '.rodata', 'consensus', 'rodata_lit', '0x2e098e0',
     'format_args! template (0x438db3)',
     dict(needle=b'\xc0\n WARN >>> \xc0\x04 @@ \xc0\x12 @@ [after_round: \xc0\x17] @ [until_block_hash: \xc0\x1a] @ [lowest_parent_round: \xc0\x16] @ [request_reasons: \xc0\x03]\n\n\x00')),
    (0x438f75, 10, '.rodata', 'consensus', 'rodata_lit', '0x4d9be30',
     'format_args! template (0x438f75)',
     dict(needle=b'\x01(\xc0\x02, \xc0\x01)\x00')),
    (0x43bf3d, 41, '.rodata', 'consensus', 'rodata_lit', '0x5a79730',
     'format_args! template (0x43bf3d)',
     dict(needle=b'\xc0&/override_consensus_rpc_c_signers.json\x00')),
    (0x43cede, 69, '.rodata', 'consensus', 'rodata_lit', '0x24b7920',
     'format_args! template (0x43cede)',
     dict(needle=b'\xc01: public_ip does not match abci state. public_ip=\xc0\x0e abci_node_ip=\xc0\x00')),
    (0x43d23c, 50, '.rodata', 'consensus', 'rodata_lit', '0x595c3a0',
     'format_args! template (0x43d23c)',
     dict(needle=b'\tQuerying \xc0% for high round, is execution behind?\x00')),
    (0x43e0ca, 33, '.rodata', 'consensus', 'rodata_lit', '0x2af8be0',
     'format_args! template (0x43e0ca)',
     dict(needle=b'\x1bconsensus connection bytes \xc0\x01:\xc0\x00')),
    (0x43e409, 11, '.rodata', 'consensus', 'rodata_lit', '0x59d70b0',
     'format_args! template (0x43e409)',
     dict(needle=b'\x06InMsg(\xc0\x01)\x00')),
    (0x43e435, 25, '.rodata', 'consensus', 'rodata_lit', '0x5a77350',
     'format_args! template (0x43e435)',
     dict(needle=b'\x16consensus rpc request \xc0\x00')),
    (0x43f1de, 49, '.rodata', 'consensus', 'rodata_lit', '0x2e098e0',
     'format_args! template (0x43f1de)',
     dict(needle=b'\xc0\x14 @@ [self.qc.round: \xc0\x15] @ [executed_round: \xc0\x01]\x00')),
    (0x43f5c0, 75, '.rodata', 'consensus', 'rodata_loc_select_ok', '0x5a79730',
     "pointer-reached string literal '/home/ubuntu/hl/code_Mainnet/z_vendor/fut...' (0x43f5c0)",
     dict(needle=b'/home/ubuntu/hl/code_Mainnet/z_vendor/futures-util/src/future/select_ok.rs\x00', pointer_reached=True)),
    (0x43f6a7, 27, '.rodata', 'consensus', 'rodata_lit', '0x59f73d0',
     'format_args! template (0x43f6a7)',
     dict(needle=b'\x18BUG: unknown validator: \xc0\x00')),
    (0x44046c, 13, '.rodata', 'consensus', 'rodata_lit', '0x2e1b6b0',
     'format_args! template (0x44046c)',
     dict(needle=b'\x07replay/\xc0\x01_\xc0\x00')),
    (0x44061c, 36, '.rodata', 'consensus', 'rodata_lit', '0x5a7e540',
     'format_args! template (0x44061c)',
     dict(needle=b'\x16forward msgs from src=\xc0\t to dest=\xc0\x00')),
    (0x44065e, 14, '.rodata', 'consensus', 'rodata_lit', '0x59f73d0',
     'format_args! template (0x44065e)',
     dict(needle=b'\xc0\x04 -> \xc0\x05: rpc\x00')),
    (0x442416, 51, '.rodata', 'consensus', 'rodata_lit', '0x2e11b00',
     'format_args! template (0x442416)',
     dict(needle=b'\xc0\x11 @@ [self.round: \xc0\x1a] @ [affected_validators: \xc0\x01]\x00')),
    (0x443411, 18, '.rodata', 'consensus', 'rodata_lit', '0x59f73d0',
     'format_args! template (0x443411)',
     dict(needle=b'\x0fTcpClient read \xc0\x00')),
    (0x449278, 17, '.rodata', 'consensus', 'rodata_lit', '0x2afa140',
     'format_args! template (0x449278)',
     dict(needle=b'\x0econsensus msg \xc0\x00')),
    (0x449289, 23, '.rodata', 'consensus', 'rodata_lit', '0x5a7f3a0',
     'format_args! template (0x449289)',
     dict(needle=b'\x14consensus broadcast \xc0\x00')),
    (0x449e8c, 47, '.rodata', 'consensus', 'rodata_lit', '0x2e1fe30',
     'format_args! template (0x449e8c)',
     dict(needle=b'\xc0!: Bad certified hashes for round=\xc0\x02: \xc0\x04 != \xc0\x00')),
    (0x449fbe, 18, '.rodata', 'consensus', 'rodata_lit', '0x5a7c4d0',
     'format_args! template (0x449fbe)',
     dict(needle=b'\x0fconsensus send \xc0\x00')),
    (0x44bd71, 13, '.rodata', 'consensus', 'rodata_lit', '0x2e1b6b0',
     'format_args! template (0x44bd71)',
     dict(needle=b'\x08Mempool(\xc0\x01)\x00')),
    (0x44bf7c, 21, '.rodata', 'consensus', 'rodata_lit', '0x57e73d0',
     'format_args! template (0x44bf7c)',
     dict(needle=b'\x12HandleStateInput::\xc0\x00')),
    (0x44f546, 36, '.rodata', 'consensus', 'rodata_lit', '0x24b7920',
     'format_args! template (0x44f546)',
     dict(needle=b'\xc0 : validator is not in node_ips: \xc0\x00')),
    (0x450600, 16, '.rodata', 'consensus', 'rodata_lit', '0x2e098e0',
     "string literal 'unproposable_txs' (0x450600)",
     dict(needle=b'unproposable_txs')),
    (0x452150, 16, '.rodata', 'consensus', 'rodata_lit', '0x582ad40',
     "string literal 'CommittedTxBytes' (0x452150)",
     dict(needle=b'CommittedTxBytes')),
    (0x455280, 16, '.rodata', 'consensus', 'rodata_lit', '0x5a79040',
     "string literal 'forwarded in msg' (0x455280)",
     dict(needle=b'forwarded in msg')),
    (0x455570, 16, '.rodata', 'consensus', 'rodata_lit', '0x5a79040',
     "string literal 'in_msg forwarder' (0x455570)",
     dict(needle=b'in_msg forwarder')),
    (0x456170, 16, '.rodata', 'consensus', 'rodata_lit', '0x2e1b6b0',
     'f64 pair [0.0, 0.9] constant (0x456170)',
     dict(needle=b'\x00\x00\x00\x00\x00\x00\x00\x00\xcd\xcc\xcc\xcc\xcc\xcc\xec?')),
    (0x4564e0, 16, '.rodata', 'consensus', 'rodata_lit', '0x2e098e0',
     "string literal 'certified_hashes' (0x4564e0)",
     dict(needle=b'certified_hashes')),
    (0x4578c0, 32, '.rodata', 'consensus', 'rodata_lit', '0x595f2e0',
     "string literal 'consensus_validator_non_tx_bytes' covering 0x4578c0 & 0x4578d0 (0x4578c0)",
     dict(needle=b'consensus_validator_non_tx_bytes', covered_addresses=['0x4578c0', '0x4578d0'])),
    (0x4592d0, 8, '.rodata', 'consensus', 'rodata_lit', '0x24b7920',
     "string literal 'node_ips' (0x4592d0)",
     dict(needle=b'node_ips')),
    (0x4593b0, 8, '.rodata', 'consensus', 'rodata_lit', '0x59d70b0',
     "string literal 'Artifact' (0x4593b0)",
     dict(needle=b'Artifact')),
    (0x459410, 8, '.rodata', 'consensus', 'rodata_lit', '0x2e1b6b0',
     'f64 constant 0.09999999999999999 (0x3fb9999999999999) (0x459410)',
     dict(needle=b'\x99\x99\x99\x99\x99\x99\xb9?')),
    (0x4594c8, 8, '.rodata', 'consensus', 'rodata_lit', '0x59f73d0',
     "string literal 'ask_peer' (0x4594c8)",
     dict(needle=b'ask_peer')),
    (0x459518, 8, '.rodata', 'consensus', 'rodata_lit', '0x2e07a00',
     'f64 constant 3.5 (0x459518)',
     dict(needle=b'\x00\x00\x00\x00\x00\x00\x0c@')),
    (0x459a10, 8, '.rodata', 'consensus', 'rodata_lit', '0x2e098e0',
     'f64 constant 0.7 (0x459a10)',
     dict(needle=b'ffffff\xe6?')),
    (0x459a20, 8, '.rodata', 'consensus', 'rodata_lit', '0x2e1b6b0',
     'f64 constant 0.3 (0x459a20)',
     dict(needle=b'333333\xd3?')),
    (0x459a70, 8, '.rodata', 'consensus', 'rodata_lit', '0x2dd3fb0',
     'f64 constant 900.0 (0x459a70)',
     dict(needle=b'\x00\x00\x00\x00\x00 \x8c@')),
    (0x459ca8, 8, '.rodata', 'consensus', 'rodata_lit', '0x5945030',
     'f64 constant 0.005 (0x459ca8)',
     dict(needle=b'{\x14\xaeG\xe1zt?')),
    (0x45a0f8, 4, '.rodata', 'consensus', 'rodata_lit', '0x4ec9510',
     "string literal 'vote' (0x45a0f8)",
     dict(needle=b'vote')),
    (0x481f69, 15, '.rodata', 'consensus', 'rodata_lit', '0x2e11b00',
     "string literal 'not implemented' (0x481f69)",
     dict(needle=b'not implemented')),
    (0x5ea6cc, 36, '.rodata', 'consensus', 'jump_table', '0x2317b10',
     'LLVM 9-entry relative switch jump table for 0x2317b10 (0x5ea6cc)',
     dict(classes=(0, 1, 2, 2, 2, 3, 4, 5, 1), block_offsets=[158, 90, 64, 64, 64, 186, 192, 71, 90])),
    (0x5ea6f0, 36, '.rodata', 'consensus', 'jump_table', '0x2317b10',
     'LLVM 9-entry relative switch jump table for 0x2317b10 (0x5ea6f0)',
     dict(classes=(0, 1, 2, 2, 2, 3, 4, 5, 1), block_offsets=[388, 254, 370, 370, 370, 379, 416, 467, 254])),
    (0x5eb0c5, 67, '.rodata', 'consensus', 'rodata_lit', '0x232b210',
     "string literal 'core::option::Option<node::consensus::hea...' (0x5eb0c5)",
     dict(needle=b'core::option::Option<node::consensus::heartbeat::HeartbeatSnapshot>')),
    (0x5eb1f5, 48, '.rodata', 'consensus', 'rodata_lit', '0x232b370',
     "string literal 'core::option::Option<node::consensus::typ...' (0x5eb1f5)",
     dict(needle=b'core::option::Option<node::consensus::types::Qc>')),
    (0x5ef158, 19, '.rodata', 'consensus', 'rodata_lit', '0x24b7920',
     "pointer-reached string literal 'CONFIGURATION ERROR' (0x5ef158)",
     dict(needle=b'CONFIGURATION ERROR', pointer_reached=True)),
    (0x5f0c44, 184, '.rodata', 'consensus', 'jump_table', '0x25fbb90',
     'LLVM 46-entry relative switch jump table for 0x25fbb90 (0x5f0c44)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45), block_offsets=[39, 3060, 2655, 2751, 1992, 3482, 3839, 3012, 3983, 2487, 3935, 1944, 2264, 3578, 1509, 2703, 1032, 3156, 3887, 4962, 3434, 3530, 4440, 5264, 2583, 2535, 6032, 727, 5525, 5742, 4031, 3108, 4079, 1770, 775, 583, 655, 516, 5790, 4701, 2064, 3204, 5192, 278, 1344, 4159])),
    (0x5f21f5, 30, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'SignableContentVerifySignature' (0x5f21f5)",
     dict(needle=b'SignableContentVerifySignature')),
    (0x5f2213, 17, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'VerifyQcSignature' (0x5f2213)",
     dict(needle=b'VerifyQcSignature')),
    (0x5f2224, 13, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'BadBlockRound' (0x5f2224)",
     dict(needle=b'BadBlockRound')),
    (0x5f2231, 11, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'block_round' (0x5f2231)",
     dict(needle=b'block_round')),
    (0x5f223c, 17, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'last_commit_round' (0x5f223c)",
     dict(needle=b'last_commit_round')),
    (0x5f224d, 22, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'BlockAlreadyRegistered' (0x5f224d)",
     dict(needle=b'BlockAlreadyRegistered')),
    (0x5f2263, 21, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'QcRoundBeforeHardfork' (0x5f2263)",
     dict(needle=b'QcRoundBeforeHardfork')),
    (0x5f2278, 10, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'QcNoQuorum' (0x5f2278)",
     dict(needle=b'QcNoQuorum')),
    (0x5f2282, 10, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'TcNoQuorum' (0x5f2282)",
     dict(needle=b'TcNoQuorum')),
    (0x5f228c, 17, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'VerifyTcSignature' (0x5f228c)",
     dict(needle=b'VerifyTcSignature')),
    (0x5f229d, 12, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'TimeoutBadQc' (0x5f229d)",
     dict(needle=b'TimeoutBadQc')),
    (0x5f22a9, 7, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'TcBadQc' (0x5f22a9)",
     dict(needle=b'TcBadQc')),
    (0x5f22b0, 14, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'BlockTcQcRound' (0x5f22b0)",
     dict(needle=b'BlockTcQcRound')),
    (0x5f22be, 26, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'BadHeartbeatAckDestination' (0x5f22be)",
     dict(needle=b'BadHeartbeatAckDestination')),
    (0x5f22d8, 19, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'heartbeat_validator' (0x5f22d8)",
     dict(needle=b'heartbeat_validator')),
    (0x5f22eb, 15, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'EmptyValidators' (0x5f22eb)",
     dict(needle=b'EmptyValidators')),
    (0x5f22fa, 12, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'Equivocation' (0x5f22fa)",
     dict(needle=b'Equivocation')),
    (0x5f2306, 11, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'known_block' (0x5f2306)",
     dict(needle=b'known_block')),
    (0x5f2311, 9, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'new_block' (0x5f2311)",
     dict(needle=b'new_block')),
    (0x5f231a, 11, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'RpcNotFound' (0x5f231a)",
     dict(needle=b'RpcNotFound')),
    (0x5f2325, 17, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'RpcNoPeerResponse' (0x5f2325)",
     dict(needle=b'RpcNoPeerResponse')),
    (0x5f2336, 7, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'RpcPeer' (0x5f2336)",
     dict(needle=b'RpcPeer')),
    (0x5f233d, 14, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'RpcBadResponse' (0x5f233d)",
     dict(needle=b'RpcBadResponse')),
    (0x5f234b, 14, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'NoClientBlocks' (0x5f234b)",
     dict(needle=b'NoClientBlocks')),
    (0x5f2359, 18, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'ClientBlockQcRound' (0x5f2359)",
     dict(needle=b'ClientBlockQcRound')),
    (0x5f236b, 5, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'round' (0x5f236b)",
     dict(needle=b'round')),
    (0x5f2370, 17, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'ClientBlockQcHash' (0x5f2370)",
     dict(needle=b'ClientBlockQcHash')),
    (0x5f2381, 13, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'ClientBlockTx' (0x5f2381)",
     dict(needle=b'ClientBlockTx')),
    (0x5f238e, 19, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'ClientBlockTxHashes' (0x5f238e)",
     dict(needle=b'ClientBlockTxHashes')),
    (0x5f23a1, 29, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'ClientBlockMissingCommitProof' (0x5f23a1)",
     dict(needle=b'ClientBlockMissingCommitProof')),
    (0x5f23be, 20, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'ClientBlockMissingTx' (0x5f23be)",
     dict(needle=b'ClientBlockMissingTx')),
    (0x5f23d2, 18, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'CommitProofChildQc' (0x5f23d2)",
     dict(needle=b'CommitProofChildQc')),
    (0x5f23e4, 23, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'CommitProofGrandchildQc' (0x5f23e4)",
     dict(needle=b'CommitProofGrandchildQc')),
    (0x5f23fb, 22, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'CommitProofConsecutive' (0x5f23fb)",
     dict(needle=b'CommitProofConsecutive')),
    (0x5f2411, 10, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'RpcRequest' (0x5f2411)",
     dict(needle=b'RpcRequest')),
    (0x5f241b, 18, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'NodeMsgDeserialize' (0x5f241b)",
     dict(needle=b'NodeMsgDeserialize')),
    (0x5f242d, 19, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'ValidatorIPMismatch' (0x5f242d)",
     dict(needle=b'ValidatorIPMismatch')),
    (0x5f2440, 9, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'validator' (0x5f2440)",
     dict(needle=b'validator')),
    (0x5f245b, 14, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'AddTxDuplicate' (0x5f245b)",
     dict(needle=b'AddTxDuplicate')),
    (0x5f2469, 14, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'AddTxCommitted' (0x5f2469)",
     dict(needle=b'AddTxCommitted')),
    (0x5f2477, 20, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'AddTxNotSignedAction' (0x5f2477)",
     dict(needle=b'AddTxNotSignedAction')),
    (0x5f248b, 23, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'TxUnexpectedBroadcaster' (0x5f248b)",
     dict(needle=b'TxUnexpectedBroadcaster')),
    (0x5f24a2, 7, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'tx_hash' (0x5f24a2)",
     dict(needle=b'tx_hash')),
    (0x5f24b4, 30, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'AddTxDuplicateBroadcasterNonce' (0x5f24b4)",
     dict(needle=b'AddTxDuplicateBroadcasterNonce')),
    (0x5f24d2, 24, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'MissingValidatorSetRound' (0x5f24d2)",
     dict(needle=b'MissingValidatorSetRound')),
    (0x5f24ea, 15, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'BlockTooManyTxs' (0x5f24ea)",
     dict(needle=b'BlockTooManyTxs')),
    (0x5f24f9, 10, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'TxTooLarge' (0x5f24f9)",
     dict(needle=b'TxTooLarge')),
    (0x5f250a, 18, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'SignerNotValidator' (0x5f250a)",
     dict(needle=b'SignerNotValidator')),
    (0x5f251c, 25, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'CertifiedRoundsOutOfOrder' (0x5f251c)",
     dict(needle=b'CertifiedRoundsOutOfOrder')),
    (0x5f2535, 22, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'certified_parent_round' (0x5f2535)",
     dict(needle=b'certified_parent_round')),
    (0x5f254b, 15, '.rodata', 'consensus', 'rodata_lit', '0x25fbb90',
     "string literal 'committed_round' (0x5f254b)",
     dict(needle=b'committed_round')),
    (0x602106, 74, '.rodata', 'consensus', 'rodata_lit', '0x2a4fc50',
     "string literal 'Home validator is inactive. May not have ...' (0x602106)",
     dict(needle=b'Home validator is inactive. May not have enough stake to be in active set.')),
    (0x60433c, 40, '.rodata', 'consensus', 'jump_table', '0x2af77f0',
     'LLVM 10-entry relative switch jump table for 0x2af77f0 (0x60433c)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9), block_offsets=[1336, 1573, 1448, 1501, 1421, 1762, 1769, 1554, 1776, 4615])),
    (0x604364, 16, '.rodata', 'consensus', 'jump_table', '0x2af8be0',
     'LLVM 4-entry relative switch jump table for 0x2af8be0 (0x604364)',
     dict(classes=(0, 1, 2, 3), block_offsets=[2011, 51, 64, 93])),
    (0x604374, 16, '.rodata', 'consensus', 'jump_table', '0x2af9c10',
     'LLVM 4-entry relative switch jump table for 0x2af9c10 (0x604374)',
     dict(classes=(0, 1, 2, 3), block_offsets=[358, 43, 56, 85])),
    (0x604384, 16, '.rodata', 'consensus', 'jump_table', '0x2afa140',
     'LLVM 4-entry relative switch jump table for 0x2afa140 (0x604384)',
     dict(classes=(0, 1, 2, 3), block_offsets=[650, 1266, 1148, 3031])),
    (0x6057ad, 62, '.rodata', 'consensus', 'rodata_lit', '0x2af77f0',
     "string literal 'internal error: entered unreachable code:...' (0x6057ad)",
     dict(needle=b'internal error: entered unreachable code: failed to match bind')),
    (0x6057eb, 53, '.rodata', 'consensus', 'rodata_lit', '0x2af77f0',
     "string literal 'all branches are disabled and there is no...' (0x6057eb)",
     dict(needle=b'all branches are disabled and there is no else branch')),
    (0x6060ba, 25, '.rodata', 'consensus', 'rodata_lit', '0x2af7150',
     "string literal 'firewall_ips_maybe_update' (0x6060ba)",
     dict(needle=b'firewall_ips_maybe_update')),
    (0x6060d3, 18, '.rodata', 'consensus', 'rodata_lit', '0x2af7150',
     "string literal 'check_computed_ips' (0x6060d3)",
     dict(needle=b'check_computed_ips')),
    (0x6060e5, 19, '.rodata', 'consensus', 'rodata_lit', '0x2af7150',
     "string literal 'update_computed_ips' (0x6060e5)",
     dict(needle=b'update_computed_ips')),
    (0x6060f8, 25, '.rodata', 'consensus', 'rodata_lit', '0x2af8be0',
     "string literal 'server_listen_get_node_ip' (0x6060f8)",
     dict(needle=b'server_listen_get_node_ip')),
    (0x606111, 24, '.rodata', 'consensus', 'rodata_lit', '0x2af8be0',
     "string literal 'consensus_tx_broadcaster' (0x606111)",
     dict(needle=b'consensus_tx_broadcaster')),
    (0x60613a, 13, '.rodata', 'consensus', 'rodata_lit', '0x2afa140',
     "string literal 'consensus_rpc' (0x60613a)",
     dict(needle=b'consensus_rpc')),
    (0x6061ae, 11, '.rodata', 'consensus', 'rodata_lit', '0x2afa140',
     "string literal 'external_tx' (0x6061ae)",
     dict(needle=b'external_tx')),
    (0x6061b9, 9, '.rodata', 'consensus', 'rodata_lit', '0x2afa140',
     "string literal 'consensus' (0x6061b9)",
     dict(needle=b'consensus')),
    (0x6061c2, 42, '.rodata', 'consensus', 'rodata_lit', '0x2afa140',
     "string literal 'Dropping tcp stream over concurrency limit' (0x6061c2)",
     dict(needle=b'Dropping tcp stream over concurrency limit')),
    (0x6061ec, 21, '.rodata', 'consensus', 'rodata_lit', '0x2afa140',
     "string literal 'consensus external tx' (0x6061ec)",
     dict(needle=b'consensus external tx')),
    (0x606201, 17, '.rodata', 'consensus', 'rodata_lit', '0x2afa140',
     "string literal 'consensus network' (0x606201)",
     dict(needle=b'consensus network')),
    (0x606212, 13, '.rodata', 'consensus', 'rodata_lit', '0x2afa140',
     "string literal 'consensus rpc' (0x606212)",
     dict(needle=b'consensus rpc')),
    (0x606f58, 56, '.rodata', 'consensus', 'rodata_lit', '0x2af8be0',
     '[u64; 7] constant [1, 5, 2, 3, 4, 6, 7] (0x606f58)',
     dict(needle=b'\x01\x00\x00\x00\x00\x00\x00\x00\x05\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x06\x00\x00\x00\x00\x00\x00\x00\x07\x00\x00\x00\x00\x00\x00\x00')),
    (0x60bec4, 36, '.rodata', 'consensus', 'jump_table', '0x2cdca20',
     'LLVM 9-entry relative switch jump table for 0x2cdca20 (0x60bec4)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8), block_offsets=[400, 747, 533, 606, 457, 801, 861, 682, 922])),
    (0x60bee8, 16, '.rodata', 'consensus', 'jump_table', '0x2cdca20',
     'LLVM 4-entry relative switch jump table for 0x2cdca20 (0x60bee8)',
     dict(classes=(0, 1, 2, 3), block_offsets=[500, 4712, 4699, 994])),
    (0x60bef8, 16, '.rodata', 'consensus', 'jump_table', '0x2cdca20',
     'LLVM 4-entry relative switch jump table for 0x2cdca20 (0x60bef8)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1017, 4833, 4818, 1263])),
    (0x60bf08, 16, '.rodata', 'consensus', 'jump_table', '0x2cdca20',
     'LLVM 4-entry relative switch jump table for 0x2cdca20 (0x60bf08)',
     dict(classes=(0, 1, 2, 3), block_offsets=[649, 4712, 4699, 1106])),
    (0x60bf18, 16, '.rodata', 'consensus', 'jump_table', '0x2cdca20',
     'LLVM 4-entry relative switch jump table for 0x2cdca20 (0x60bf18)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1129, 4863, 4848, 1341])),
    (0x60bf28, 16, '.rodata', 'consensus', 'jump_table', '0x2cdca20',
     'LLVM 4-entry relative switch jump table for 0x2cdca20 (0x60bf28)',
     dict(classes=(0, 1, 2, 3), block_offsets=[576, 4712, 4699, 1050])),
    (0x60bf38, 16, '.rodata', 'consensus', 'jump_table', '0x2cdca20',
     'LLVM 4-entry relative switch jump table for 0x2cdca20 (0x60bf38)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1073, 4803, 4788, 1302])),
    (0x60bf48, 16, '.rodata', 'consensus', 'jump_table', '0x2cdca20',
     'LLVM 4-entry relative switch jump table for 0x2cdca20 (0x60bf48)',
     dict(classes=(0, 1, 2, 3), block_offsets=[780, 4712, 4699, 1209])),
    (0x60bf58, 16, '.rodata', 'consensus', 'jump_table', '0x2cdca20',
     'LLVM 4-entry relative switch jump table for 0x2cdca20 (0x60bf58)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1229, 4743, 4725, 1416])),
    (0x60bf68, 16, '.rodata', 'consensus', 'jump_table', '0x2cdca20',
     'LLVM 4-entry relative switch jump table for 0x2cdca20 (0x60bf68)',
     dict(classes=(0, 1, 2, 3), block_offsets=[436, 4712, 4699, 1162])),
    (0x60bf78, 16, '.rodata', 'consensus', 'jump_table', '0x2cdca20',
     'LLVM 4-entry relative switch jump table for 0x2cdca20 (0x60bf78)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1182, 4773, 4758, 1380])),
    (0x6160e8, 36, '.rodata', 'consensus', 'jump_table', '0x2e098e0',
     'LLVM 9-entry relative switch jump table for 0x2e098e0 (0x6160e8)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8), block_offsets=[154, 882, 282, 507, 256, 1388, 1699, 541, 2040])),
    (0x61610c, 16, '.rodata', 'consensus', 'jump_table', '0x2e098e0',
     'LLVM 4-entry relative switch jump table for 0x2e098e0 (0x61610c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[204, 2573, 2560, 2564])),
    (0x61611c, 16, '.rodata', 'consensus', 'jump_table', '0x2e098e0',
     'LLVM 4-entry relative switch jump table for 0x2e098e0 (0x61611c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[2745, 3608, 3015, 3489])),
    (0x61612c, 28, '.rodata', 'consensus', 'jump_table', '0x2e098e0',
     'LLVM 7-entry relative switch jump table for 0x2e098e0 (0x61612c)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6), block_offsets=[2990, 7649, 6769, 7484, 6447, 7858, 8183])),
    (0x616c04, 12, '.rodata', 'consensus', 'rodata_lit', '0x2e13ea0',
     'chrono::NaiveDateTime::UNIX_EPOCH [0x00f6401a_u32, 0, 0] (0x616c04)',
     dict(needle=b'\x1a@\xf6\x00\x00\x00\x00\x00\x00\x00\x00\x00')),
    (0x616fb5, 126, '.rodata', 'consensus', 'rodata_lit', '0x2e11b00',
     'format_args! template (0x616fb5)',
     dict(needle=b'wfound disconnected validator pairs (dest -> source -> last_round) where either source or destination is home validator\n\xc1 \x00\x80`\x00')),
    (0x6170f9, 62, '.rodata', 'consensus', 'rodata_lit', '0x2e098e0',
     "string literal 'Not sending heartbeat because execution r...' (0x6170f9)",
     dict(needle=b'Not sending heartbeat because execution round is far behind qc')),
    (0x617137, 6, '.rodata', 'consensus', 'rodata_lit', '0x2e1b6b0',
     "string literal 'status' (0x617137)",
     dict(needle=b'status')),
    (0x617146, 10, '.rodata', 'consensus', 'rodata_lit', '0x2e098e0',
     "string literal 'add_rpc_tx' (0x617146)",
     dict(needle=b'add_rpc_tx')),
    (0x617150, 5, '.rodata', 'consensus', 'rodata_lit', '0x2e098e0',
     "string literal 'known' (0x617150)",
     dict(needle=b'known')),
    (0x617155, 5, '.rodata', 'consensus', 'rodata_lit', '0x2e098e0',
     "string literal 'added' (0x617155)",
     dict(needle=b'added')),
    (0x61715a, 3, '.rodata', 'consensus', 'rodata_lit', '0x2e098e0',
     "string literal 'err' (0x61715a)",
     dict(needle=b'err')),
    (0x61715d, 29, '.rodata', 'consensus', 'rodata_lit', '0x2e1da10',
     "string literal 'store_block unknown tx hashes' (0x61715d)",
     dict(needle=b'store_block unknown tx hashes')),
    (0x61717a, 9, '.rodata', 'consensus', 'rodata_lit', '0x2e157c0',
     "string literal 'committed' (0x61717a)",
     dict(needle=b'committed')),
    (0x617183, 12, '.rodata', 'consensus', 'rodata_lit', '0x2e157c0',
     "string literal 'block hashes' (0x617183)",
     dict(needle=b'block hashes')),
    (0x61718f, 9, '.rodata', 'consensus', 'rodata_lit', '0x2e157c0',
     "string literal 'tx hashes' (0x61718f)",
     dict(needle=b'tx hashes')),
    (0x617198, 21, '.rodata', 'consensus', 'rodata_lit', '0x2e157c0',
     "string literal 'committed block sizes' (0x617198)",
     dict(needle=b'committed block sizes')),
    (0x6171ad, 14, '.rodata', 'consensus', 'rodata_lit', '0x2e1da10',
     "string literal 'register_block' (0x6171ad)",
     dict(needle=b'register_block')),
    (0x6171bb, 15, '.rodata', 'consensus', 'rodata_lit', '0x2e157c0',
     "string literal 'dropping blocks' (0x6171bb)",
     dict(needle=b'dropping blocks')),
    (0x6171ca, 19, '.rodata', 'consensus', 'rodata_lit', '0x2e098e0',
     "string literal 'committed_tx_hashes' (0x6171ca)",
     dict(needle=b'committed_tx_hashes')),
    (0x6171dd, 14, '.rodata', 'consensus', 'rodata_lit', '0x2e098e0',
     "string literal 'proposable_txs' (0x6171dd)",
     dict(needle=b'proposable_txs')),
    (0x6171eb, 6, '.rodata', 'consensus', 'rodata_lit', '0x2e098e0',
     "string literal 'blocks' (0x6171eb)",
     dict(needle=b'blocks')),
    (0x6171f1, 12, '.rodata', 'consensus', 'rodata_lit', '0x2e098e0',
     "string literal 'rpc_requests' (0x6171f1)",
     dict(needle=b'rpc_requests')),
    (0x6171fd, 10, '.rodata', 'consensus', 'rodata_lit', '0x2e098e0',
     "string literal 'Size stats' (0x6171fd)",
     dict(needle=b'Size stats')),
    (0x617207, 24, '.rodata', 'consensus', 'rodata_lit', '0x2e1da10',
     "string literal 'evicting displaced block' (0x617207)",
     dict(needle=b'evicting displaced block')),
    (0x61721f, 21, '.rodata', 'consensus', 'rodata_lit', '0x2e098e0',
     "string literal 'handle_blocks_and_txs' (0x61721f)",
     dict(needle=b'handle_blocks_and_txs')),
    (0x617234, 38, '.rodata', 'consensus', 'rodata_lit', '0x2e098e0',
     "string literal 'Received partial BlocksAndTxs response' (0x617234)",
     dict(needle=b'Received partial BlocksAndTxs response')),
    (0x61725a, 65, '.rodata', 'consensus', 'rodata_lit', '0x2e098e0',
     "string literal 'Received large BlocksAndTxs response. Is ...' (0x61725a)",
     dict(needle=b'Received large BlocksAndTxs response. Is the node falling behind?')),
    (0x61729b, 19, '.rodata', 'consensus', 'rodata_lit', '0x2e1fe30',
     "pointer-reached string literal 'CONFIGURATION ERROR' (0x61729b)",
     dict(needle=b'CONFIGURATION ERROR', pointer_reached=True)),
    (0x6172ae, 12, '.rodata', 'consensus', 'rodata_lit', '0x2e157c0',
     "string literal 'dropping txs' (0x6172ae)",
     dict(needle=b'dropping txs')),
    (0x6172ba, 27, '.rodata', 'consensus', 'rodata_lit', '0x2e098e0',
     "string literal 'Pruned rpc request throttle' (0x6172ba)",
     dict(needle=b'Pruned rpc request throttle')),
    (0x6172d5, 14, '.rodata', 'consensus', 'rodata_lit', '0x2e20050',
     "string literal 'Making request' (0x6172d5)",
     dict(needle=b'Making request')),
    (0x6172e3, 6, '.rodata', 'consensus', 'rodata_lit', '0x2e1a120',
     "string literal 'add_tx' (0x6172e3)",
     dict(needle=b'add_tx')),
    (0x6172e9, 2, '.rodata', 'consensus', 'rodata_lit', '0x2e1a120',
     "string literal 'ok' (0x6172e9)",
     dict(needle=b'ok')),
    (0x6172eb, 10, '.rodata', 'consensus', 'rodata_lit', '0x2e21840',
     "string literal 'Registered' (0x6172eb)",
     dict(needle=b'Registered')),
    (0x6172f5, 6, '.rodata', 'consensus', 'rodata_lit', '0x2e21840',
     "string literal 'NotNew' (0x6172f5)",
     dict(needle=b'NotNew')),
    (0x617346, 7, '.rodata', 'consensus', 'rodata_lit', '0x2e1b6b0',
     "string literal 'mempool' (0x617346)",
     dict(needle=b'mempool')),
    (0x9172f2, 25, '.rodata', 'consensus', 'rodata_lit', '0x4dfe6d0',
     "string literal 'firewall_ips_maybe_update' (0x9172f2)",
     dict(needle=b'firewall_ips_maybe_update')),
    (0x91730b, 18, '.rodata', 'consensus', 'rodata_lit', '0x4dfe6d0',
     "string literal 'check_computed_ips' (0x91730b)",
     dict(needle=b'check_computed_ips')),
    (0x91731d, 19, '.rodata', 'consensus', 'rodata_lit', '0x4dfe6d0',
     "string literal 'update_computed_ips' (0x91731d)",
     dict(needle=b'update_computed_ips')),
    (0x917342, 15, '.rodata', 'consensus', 'rodata_lit', '0x4d52510',
     "string literal 'hard_validators' (0x917342)",
     dict(needle=b'hard_validators')),
    (0x9173a8, 55, '.rodata', 'consensus', 'rodata_lit', '0x4e05020',
     "string literal 'core::option::Option<node::consensus::rpc...' (0x9173a8)",
     dict(needle=b'core::option::Option<node::consensus::rpc::RpcResponse>')),
    (0x917451, 48, '.rodata', 'consensus', 'rodata_lit', '0x4e05180',
     "string literal 'core::option::Option<node::consensus::typ...' (0x917451)",
     dict(needle=b'core::option::Option<node::consensus::types::Qc>')),
    (0x9174b5, 127, '.rodata', 'consensus', 'rodata_lit', '0x4e052f0',
     "string literal 'core::option::Option<alloc::sync::Arc<all...' (0x9174b5)",
     dict(needle=b'core::option::Option<alloc::sync::Arc<alloc::vec::Vec<(l1::node_types::abci_block::ConsensusTxHash, node::consensus::tx::Tx)>>>')),
    (0x9180e8, 16, '.rodata', 'consensus', 'jump_table', '0x4ec8e80',
     'LLVM 4-entry relative switch jump table for 0x4ec8e80 (0x9180e8)',
     dict(classes=(0, 1, 2, 3), block_offsets=[63, 711, 288, 514])),
    (0x91811c, 20, '.rodata', 'consensus', 'jump_table', '0x4eca000',
     'LLVM 5-entry relative switch jump table for 0x4eca000 (0x91811c)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[50, 549, 310, 440, 180])),
    (0x9188f1, 5, '.rodata', 'consensus', 'rodata_lit', '0x4ec8170',
     "string literal 'round' (0x9188f1)",
     dict(needle=b'round')),
    (0x9188f6, 26, '.rodata', 'consensus', 'rodata_lit', '0x4ec8170',
     "string literal 'round_to_jailed_validators' (0x9188f6)",
     dict(needle=b'round_to_jailed_validators')),
    (0x918910, 15, '.rodata', 'consensus', 'rodata_lit', '0x4ec8350',
     "string literal 'last_vote_round' (0x918910)",
     dict(needle=b'last_vote_round')),
    (0x91891f, 17, '.rodata', 'consensus', 'rodata_lit', '0x4ec8350',
     "string literal 'last_commit_round' (0x91891f)",
     dict(needle=b'last_commit_round')),
    (0x918930, 17, '.rodata', 'consensus', 'rodata_lit', '0x4ec8350',
     "string literal 'jailed_validators' (0x918930)",
     dict(needle=b'jailed_validators')),
    (0x91894d, 22, '.rodata', 'consensus', 'rodata_lit', '0x4ec8580',
     "string literal 'certified_parent_round' (0x91894d)",
     dict(needle=b'certified_parent_round')),
    (0x918963, 15, '.rodata', 'consensus', 'rodata_lit', '0x4ec8580',
     "string literal 'committed_round' (0x918963)",
     dict(needle=b'committed_round')),
    (0x918972, 10, '.rodata', 'consensus', 'rodata_lit', '0x4ec8580',
     "string literal 'block_hash' (0x918972)",
     dict(needle=b'block_hash')),
    (0x91897c, 7, '.rodata', 'consensus', 'rodata_lit', '0x4ec8580',
     "string literal 'signers' (0x91897c)",
     dict(needle=b'signers')),
    (0x918983, 13, '.rodata', 'consensus', 'rodata_lit', '0x4ec87d0',
     "string literal 'high_qc_round' (0x918983)",
     dict(needle=b'high_qc_round')),
    (0x918990, 27, '.rodata', 'consensus', 'rodata_lit', '0x4ec87d0',
     "string literal 'validator_to_attested_round' (0x918990)",
     dict(needle=b'validator_to_attested_round')),
    (0x9189da, 9, '.rodata', 'consensus', 'rodata_lit', '0x4ec8c00',
     "string literal 'tx_hashes' (0x9189da)",
     dict(needle=b'tx_hashes')),
    (0x9189e3, 2, '.rodata', 'consensus', 'rodata_lit', '0x4ec8c00',
     "string literal 'qc' (0x9189e3)",
     dict(needle=b'qc')),
    (0x9189e5, 2, '.rodata', 'consensus', 'rodata_lit', '0x4ec8c00',
     "string literal 'tc' (0x9189e5)",
     dict(needle=b'tc')),
    (0x9189e7, 6, '.rodata', 'consensus', 'rodata_lit', '0x4ec8e80',
     "string literal 'sender' (0x9189e7)",
     dict(needle=b'sender')),
    (0x9189ed, 3, '.rodata', 'consensus', 'rodata_lit', '0x4ec8e80',
     "string literal 'msg' (0x9189ed)",
     dict(needle=b'msg')),
    (0x9189f0, 11, '.rodata', 'consensus', 'rodata_lit', '0x4ec8e80',
     "string literal 'external_tx' (0x9189f0)",
     dict(needle=b'external_tx')),
    (0x9189fb, 7, '.rodata', 'consensus', 'rodata_lit', '0x4ec8e80',
     "string literal 'request' (0x9189fb)",
     dict(needle=b'request')),
    (0x918a02, 10, '.rodata', 'consensus', 'rodata_lit', '0x4ec8e80',
     "string literal 'rpc_failed' (0x918a02)",
     dict(needle=b'rpc_failed')),
    (0x918a0c, 10, '.rodata', 'consensus', 'rodata_lit', '0x4ec9310',
     "string literal 'prev_round' (0x918a0c)",
     dict(needle=b'prev_round')),
    (0x918a16, 6, '.rodata', 'consensus', 'rodata_lit', '0x4ec9310',
     "string literal 'reason' (0x918a16)",
     dict(needle=b'reason')),
    (0x918a1c, 13, '.rodata', 'consensus', 'rodata_lit', '0x4ec9510',
     "string literal 'OutMsgConcise' (0x918a1c)",
     dict(needle=b'OutMsgConcise')),
    (0x918a29, 11, '.rodata', 'consensus', 'rodata_lit', '0x4ec9510',
     "string literal 'ClientBlock' (0x918a29)",
     dict(needle=b'ClientBlock')),
    (0x918a34, 11, '.rodata', 'consensus', 'rodata_lit', '0x4ec9510',
     "string literal 'destination' (0x918a34)",
     dict(needle=b'destination')),
    (0x918a3f, 13, '.rodata', 'consensus', 'rodata_lit', '0x4ec9510',
     "string literal 'heartbeat_ack' (0x918a3f)",
     dict(needle=b'heartbeat_ack')),
    (0x918a4c, 10, '.rodata', 'consensus', 'rodata_lit', '0x4ec9510',
     "string literal 'RpcRequest' (0x918a4c)",
     dict(needle=b'RpcRequest')),
    (0x918a56, 9, '.rodata', 'consensus', 'rodata_lit', '0x4ec9970',
     "string literal 'validator' (0x918a56)",
     dict(needle=b'validator')),
    (0x918a5f, 3, '.rodata', 'consensus', 'rodata_lit', '0x4ec9b90',
     "string literal 'txs' (0x918a5f)",
     dict(needle=b'txs')),
    (0x918a62, 9, '.rodata', 'consensus', 'rodata_lit', '0x4ec9b90',
     "string literal 'proof_len' (0x918a62)",
     dict(needle=b'proof_len')),
    (0x918a6b, 7, '.rodata', 'consensus', 'rodata_lit', '0x4ec9b90',
     "string literal 'txs_len' (0x918a6b)",
     dict(needle=b'txs_len')),
    (0x918a72, 13, '.rodata', 'consensus', 'rodata_lit', '0x4ec9dc0',
     "string literal 'next_proposer' (0x918a72)",
     dict(needle=b'next_proposer')),
    (0x918a7f, 7, '.rodata', 'consensus', 'rodata_lit', '0x4ec9dc0',
     "string literal 'suspect' (0x918a7f)",
     dict(needle=b'suspect')),
    (0x918a86, 9, '.rodata', 'consensus', 'rodata_lit', '0x2e1b6b0',
     "string literal 'consensus' (0x918a86)",
     dict(needle=b'consensus')),
    (0x918a8f, 2, '.rodata', 'consensus', 'rodata_lit', '0x4eca000',
     "string literal 'in' (0x918a8f)",
     dict(needle=b'in')),
    (0x918a91, 15, '.rodata', 'consensus', 'rodata_lit', '0x4eca000',
     "string literal 'execution state' (0x918a91)",
     dict(needle=b'execution state')),
    (0x918aa0, 3, '.rodata', 'consensus', 'rodata_lit', '0x4eca000',
     "string literal 'out' (0x918aa0)",
     dict(needle=b'out')),
    (0x918aa3, 6, '.rodata', 'consensus', 'rodata_lit', '0x4eca000',
     "string literal 'status' (0x918aa3)",
     dict(needle=b'status')),
    (0x918aa9, 13, '.rodata', 'consensus', 'rodata_lit', '0x4eca000',
     "string literal 'round advance' (0x918aa9)",
     dict(needle=b'round advance')),
    (0x91929c, 16, '.rodata', 'consensus', 'jump_table', '0x4faf9c0',
     'LLVM 4-entry relative switch jump table for 0x4faf9c0 (0x91929c)',
     dict(classes=(0, 1, 2, 3), block_offsets=[990, 122, 109, 46])),
    (0x9192ac, 16, '.rodata', 'consensus', 'jump_table', '0x4faf9c0',
     'LLVM 4-entry relative switch jump table for 0x4faf9c0 (0x9192ac)',
     dict(classes=(0, 1, 2, 3), block_offsets=[70, 150, 135, 79])),
    (0x9192bc, 16, '.rodata', 'consensus', 'jump_table', '0x4faf9c0',
     'LLVM 4-entry relative switch jump table for 0x4faf9c0 (0x9192bc)',
     dict(classes=(0, 1, 2, 3), block_offsets=[103, 180, 165, 232])),
    (0x91998a, 10, '.rodata', 'consensus', 'rodata_lit', '0x4faf560',
     "string literal 'rpc update' (0x91998a)",
     dict(needle=b'rpc update')),
    (0x919994, 19, '.rodata', 'consensus', 'rodata_lit', '0x4faf560',
     "string literal 'consensus rpc store' (0x919994)",
     dict(needle=b'consensus rpc store')),
    (0x9199a7, 13, '.rodata', 'consensus', 'rodata_lit', '0x4faf9c0',
     "string literal 'tx_hash_to_tx' (0x9199a7)",
     dict(needle=b'tx_hash_to_tx')),
    (0x9199b4, 26, '.rodata', 'consensus', 'rodata_lit', '0x4faf9c0',
     "string literal 'block_hash_to_signed_block' (0x9199b4)",
     dict(needle=b'block_hash_to_signed_block')),
    (0x9199ce, 20, '.rodata', 'consensus', 'rodata_lit', '0x4faf9c0',
     "string literal 'Rpc store size stats' (0x9199ce)",
     dict(needle=b'Rpc store size stats')),
    (0x919ad2, 6, '.rodata', 'consensus', 'rodata_lit', '0x4fb5970',
     "string literal 'Signed' (0x919ad2)",
     dict(needle=b'Signed')),
    (0x919ad8, 9, '.rodata', 'consensus', 'rodata_lit', '0x4fb5970',
     "string literal 'signature' (0x919ad8)",
     dict(needle=b'signature')),
    (0x919ae1, 7, '.rodata', 'consensus', 'rodata_lit', '0x4fb5970',
     "string literal 'content' (0x919ae1)",
     dict(needle=b'content')),
    (0x919ae8, 11, '.rodata', 'consensus', 'rodata_lit', '0x4f0dd90',
     "string literal 'ClientBlock' (0x919ae8)",
     dict(needle=b'ClientBlock')),
    (0x919af3, 5, '.rodata', 'consensus', 'rodata_lit', '0x4f0dd90',
     "string literal 'proof' (0x919af3)",
     dict(needle=b'proof')),
    (0x919af8, 3, '.rodata', 'consensus', 'rodata_lit', '0x4f0dd90',
     "string literal 'txs' (0x919af8)",
     dict(needle=b'txs')),
    (0x919afb, 11, '.rodata', 'consensus', 'rodata_lit', '0x4f0dcb0',
     "string literal 'CommitProof' (0x919afb)",
     dict(needle=b'CommitProof')),
    (0x919b06, 5, '.rodata', 'consensus', 'rodata_lit', '0x4f0dcb0',
     "string literal 'child' (0x919b06)",
     dict(needle=b'child')),
    (0x919b0b, 13, '.rodata', 'consensus', 'rodata_lit', '0x4f0dcb0',
     "string literal 'grandchild_qc' (0x919b0b)",
     dict(needle=b'grandchild_qc')),
    (0x9204d1, 7, '.rodata', 'consensus', 'rodata_lit', '0x5265790',
     "string literal 'dry_run' (0x9204d1)",
     dict(needle=b'dry_run')),
    (0x9204d8, 26, '.rodata', 'consensus', 'rodata_lit', '0x5265790',
     "string literal 'latency_ema_jail_threshold' (0x9204d8)",
     dict(needle=b'latency_ema_jail_threshold')),
    (0x923e80, 36, '.rodata', 'consensus', 'jump_table', '0x54284b0',
     'LLVM 9-entry relative switch jump table for 0x54284b0 (0x923e80)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8), block_offsets=[62, 171, 123, 133, 113, 186, 196, 143, 221])),
    (0x923ea4, 16, '.rodata', 'consensus', 'jump_table', '0x54284b0',
     'LLVM 4-entry relative switch jump table for 0x54284b0 (0x923ea4)',
     dict(classes=(0, 1, 2, 3), block_offsets=[97, 311, 239, 277])),
    (0x9255b2, 23, '.rodata', 'consensus', 'rodata_lit', '0x54283f0',
     "string literal 'consensus replay output' (0x9255b2)",
     dict(needle=b'consensus replay output')),
    (0x9255c9, 22, '.rodata', 'consensus', 'rodata_lit', '0x54284b0',
     "string literal 'consensus replay input' (0x9255c9)",
     dict(needle=b'consensus replay input')),
    (0x9359e4, 24, '.rodata', 'consensus', 'jump_table', '0x57e73d0',
     'LLVM 6-entry relative switch jump table for 0x57e73d0 (0x9359e4)',
     dict(classes=(0, 1, 2, 3, 4, 5), block_offsets=[57, 280, 158, 216, 126, 346])),
    (0x9359fc, 16, '.rodata', 'consensus', 'jump_table', '0x57e7f20',
     'LLVM 4-entry relative switch jump table for 0x57e7f20 (0x9359fc)',
     dict(classes=(0, 1, 2, 3), block_offsets=[64, 440, 346, 407])),
    (0x935a0c, 28, '.rodata', 'consensus', 'jump_table', '0x57e7f20',
     'LLVM 7-entry relative switch jump table for 0x57e7f20 (0x935a0c)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6), block_offsets=[122, 832, 798, 814, 725, 856, 874])),
    (0x935a28, 36, '.rodata', 'consensus', 'jump_table', '0x57e82e0',
     'LLVM 9-entry relative switch jump table for 0x57e82e0 (0x935a28)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8), block_offsets=[63, 437, 106, 143, 80, 539, 553, 206, 591])),
    (0x935a4c, 36, '.rodata', 'consensus', 'jump_table', '0x57e82e0',
     'LLVM 9-entry relative switch jump table for 0x57e82e0 (0x935a4c)',
     dict(classes=(0, 0, 0, 1, 0, 2, 0, 3, 4), block_offsets=[956, 956, 956, 977, 956, 1001, 956, 964, 1011])),
    (0x935a70, 36, '.rodata', 'consensus', 'jump_table', '0x57e8d40',
     'LLVM 9-entry relative switch jump table for 0x57e8d40 (0x935a70)',
     dict(classes=(0, 0, 0, 1, 0, 2, 0, 3, 4), block_offsets=[198, 198, 198, 219, 198, 243, 198, 206, 256])),
    (0x935b5c, 40, '.rodata', 'consensus', 'jump_table', '0x581fd50',
     'LLVM 10-entry relative switch jump table for 0x581fd50 (0x935b5c)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9), block_offsets=[22, 148, 85, 106, 43, 169, 190, 127, 211, 64])),
    (0x935c44, 20, '.rodata', 'consensus', 'jump_table', '0x5823db0',
     'LLVM 5-entry relative switch jump table for 0x5823db0 (0x935c44)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[72, 336, 183, 214, 107])),
    (0x935c58, 20, '.rodata', 'consensus', 'jump_table', '0x5823db0',
     'LLVM 5-entry relative switch jump table for 0x5823db0 (0x935c58)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[466, 641, 555, 598, 512])),
    (0x935ca0, 36, '.rodata', 'consensus', 'jump_table', '0x582ad40',
     'LLVM 9-entry relative switch jump table for 0x582ad40 (0x935ca0)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8), block_offsets=[22, 127, 64, 85, 43, 148, 169, 106, 190])),
    (0x9362ee, 20, '.rodata', 'consensus', 'rodata_lit', '0x57e73d0',
     "string literal 'HandleAllStateInputs' (0x9362ee)",
     dict(needle=b'HandleAllStateInputs')),
    (0x936302, 17, '.rodata', 'consensus', 'rodata_lit', '0x57e73d0',
     "string literal 'WallClockBlockGap' (0x936302)",
     dict(needle=b'WallClockBlockGap')),
    (0x936313, 29, '.rodata', 'consensus', 'rodata_lit', '0x57e8d40',
     "string literal 'Hyperliquid Consensus Payload' covering 0x936313 & 0x936320 (0x936313)",
     dict(needle=b'Hyperliquid Consensus Payload', covered_addresses=['0x936313', '0x936320'])),
    (0x9364de, 5, '.rodata', 'consensus', 'rodata_lit', '0x581fd50',
     "string literal 'Block' (0x9364de)",
     dict(needle=b'Block')),
    (0x9364e3, 7, '.rodata', 'consensus', 'rodata_lit', '0x581fd50',
     "string literal 'Timeout' (0x9364e3)",
     dict(needle=b'Timeout')),
    (0x9364ea, 2, '.rodata', 'consensus', 'rodata_lit', '0x581fd50',
     "string literal 'Tc' (0x9364ea)",
     dict(needle=b'Tc')),
    (0x9364ec, 9, '.rodata', 'consensus', 'rodata_lit', '0x581fd50',
     "string literal 'Heartbeat' (0x9364ec)",
     dict(needle=b'Heartbeat')),
    (0x9364f5, 12, '.rodata', 'consensus', 'rodata_lit', '0x581fd50',
     "string literal 'HeartbeatAck' (0x9364f5)",
     dict(needle=b'HeartbeatAck')),
    (0x936501, 2, '.rodata', 'consensus', 'rodata_lit', '0x581fd50',
     "string literal 'Tx' (0x936501)",
     dict(needle=b'Tx')),
    (0x936560, 10, '.rodata', 'consensus', 'rodata_lit', '0x581fd50',
     "string literal 'ExternalTx' (0x936560)",
     dict(needle=b'ExternalTx')),
    (0x93656a, 11, '.rodata', 'consensus', 'rodata_lit', '0x581fd50',
     "string literal 'RpcResponse' (0x93656a)",
     dict(needle=b'RpcResponse')),
    (0x936575, 9, '.rodata', 'consensus', 'rodata_lit', '0x581fd50',
     "string literal 'RpcFailed' (0x936575)",
     dict(needle=b'RpcFailed')),
    (0x9365e7, 15, '.rodata', 'consensus', 'rodata_lit', '0x582ad40',
     "string literal 'CommittedBlocks' (0x9365e7)",
     dict(needle=b'CommittedBlocks')),
    (0x9365f6, 12, '.rodata', 'consensus', 'rodata_lit', '0x582ad40',
     "string literal 'CommittedTxs' (0x9365f6)",
     dict(needle=b'CommittedTxs')),
    (0x936602, 10, '.rodata', 'consensus', 'rodata_lit', '0x582ad40',
     "string literal 'DroppedTxs' (0x936602)",
     dict(needle=b'DroppedTxs')),
    (0x93660c, 21, '.rodata', 'consensus', 'rodata_lit', '0x582ad40',
     "string literal 'RpcRequestsRegistered' (0x93660c)",
     dict(needle=b'RpcRequestsRegistered')),
    (0x936621, 15, '.rodata', 'consensus', 'rodata_lit', '0x582ad40',
     "string literal 'RpcRequestsSent' (0x936621)",
     dict(needle=b'RpcRequestsSent')),
    (0x936630, 7, '.rodata', 'consensus', 'rodata_lit', '0x582ad40',
     "string literal 'RoundQc' (0x936630)",
     dict(needle=b'RoundQc')),
    (0x936637, 7, '.rodata', 'consensus', 'rodata_lit', '0x582ad40',
     "string literal 'RoundTc' (0x936637)",
     dict(needle=b'RoundTc')),
    (0x93663e, 12, '.rodata', 'consensus', 'rodata_lit', '0x582ad40',
     "string literal 'RoundCatchUp' (0x93663e)",
     dict(needle=b'RoundCatchUp')),
    (0x937a20, 36, '.rodata', 'consensus', 'jump_table', '0x59d70b0',
     'LLVM 9-entry relative switch jump table for 0x59d70b0 (0x937a20)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8), block_offsets=[33, 191, 116, 141, 91, 216, 241, 166, 266])),
    (0x937b98, 40, '.rodata', 'consensus', 'rodata_lit', '0x5a79730',
     "string literal 'iterator provided to select_ok was empty' (0x937b98)",
     dict(needle=b'iterator provided to select_ok was empty')),
    (0x9383de, 17, '.rodata', 'consensus', 'rodata_lit', '0x595c3a0',
     "string literal 'jailed validators' (0x9383de)",
     dict(needle=b'jailed validators')),
    (0x9383ef, 6, '.rodata', 'consensus', 'rodata_lit', '0x595e5c0',
     "string literal 'stakes' (0x9383ef)",
     dict(needle=b'stakes')),
    (0x9383f5, 28, '.rodata', 'consensus', 'rodata_lit', '0x595f2e0',
     "string literal 'consensus_validator_tx_bytes' covering 0x9383f5 & 0x938401 (0x9383f5)",
     dict(needle=b'consensus_validator_tx_bytes', covered_addresses=['0x9383f5', '0x938401'])),
    (0x938416, 17, '.rodata', 'consensus', 'rodata_lit', '0x595f490',
     "string literal 'jailed_validators' (0x938416)",
     dict(needle=b'jailed_validators')),
    (0x938427, 22, '.rodata', 'consensus', 'rodata_lit', '0x59406d0',
     "string literal 'certified_parent_round' (0x938427)",
     dict(needle=b'certified_parent_round')),
    (0x93843d, 15, '.rodata', 'consensus', 'rodata_lit', '0x59406d0',
     "string literal 'committed_round' (0x93843d)",
     dict(needle=b'committed_round')),
    (0x93844c, 10, '.rodata', 'consensus', 'rodata_lit', '0x59406d0',
     "string literal 'block_hash' (0x93844c)",
     dict(needle=b'block_hash')),
    (0x938474, 6, '.rodata', 'consensus', 'rodata_lit', '0x59d70b0',
     "string literal 'L1Hash' (0x938474)",
     dict(needle=b'L1Hash')),
    (0x9384fd, 10, '.rodata', 'consensus', 'rodata_lit', '0x59406d0',
     "string literal 'signatures' (0x9384fd)",
     dict(needle=b'signatures')),
    (0x938507, 2, '.rodata', 'consensus', 'rodata_lit', '0x59406d0',
     "string literal 'Qc' (0x938507)",
     dict(needle=b'Qc')),
    (0x938509, 2, '.rodata', 'consensus', 'rodata_lit', '0x5941570',
     "string literal 'Tc' (0x938509)",
     dict(needle=b'Tc')),
    (0x93850b, 7, '.rodata', 'consensus', 'rodata_lit', '0x5966290',
     "string literal 'high_qc' (0x93850b)",
     dict(needle=b'high_qc')),
    (0x93854c, 2, '.rodata', 'consensus', 'rodata_lit', '0x5941570',
     "string literal 'tc' (0x93854c)",
     dict(needle=b'tc')),
    (0x93854e, 9, '.rodata', 'consensus', 'rodata_lit', '0x5941570',
     "string literal 'higher_qc' (0x93854e)",
     dict(needle=b'higher_qc')),
    (0x938557, 10, '.rodata', 'consensus', 'rodata_lit', '0x59d70b0',
     "string literal 'AbciDigest' (0x938557)",
     dict(needle=b'AbciDigest')),
    (0x9385ff, 29, '.rodata', 'consensus', 'rodata_lit', '0x59d6b80',
     "string literal 'Unexpected proposer for block' (0x9385ff)",
     dict(needle=b'Unexpected proposer for block')),
    (0x93861c, 14, '.rodata', 'consensus', 'rodata_lit', '0x59d70b0',
     "string literal 'ExecutionState' (0x93861c)",
     dict(needle=b'ExecutionState')),
    (0x93862a, 14, '.rodata', 'consensus', 'rodata_lit', '0x59d70b0',
     "string literal 'TriggerTimeout' (0x93862a)",
     dict(needle=b'TriggerTimeout')),
    (0x938638, 15, '.rodata', 'consensus', 'rodata_lit', '0x59d70b0',
     "string literal 'EmptyBlockTimer' (0x938638)",
     dict(needle=b'EmptyBlockTimer')),
    (0x938647, 18, '.rodata', 'consensus', 'rodata_lit', '0x59d70b0',
     "string literal 'PeriodicVoteStream' (0x938647)",
     dict(needle=b'PeriodicVoteStream')),
    (0x938659, 13, '.rodata', 'consensus', 'rodata_lit', '0x59d70b0',
     "string literal 'JailVoteTimer' (0x938659)",
     dict(needle=b'JailVoteTimer')),
    (0x9386d8, 16, '.rodata', 'consensus', 'jump_table', '0x59f73d0',
     'LLVM 4-entry relative switch jump table for 0x59f73d0 (0x9386d8)',
     dict(classes=(0, 1, 2, 3), block_offsets=[114, 7621, 7608, 400])),
    (0x9386e8, 16, '.rodata', 'consensus', 'jump_table', '0x59f73d0',
     'LLVM 4-entry relative switch jump table for 0x59f73d0 (0x9386e8)',
     dict(classes=(0, 1, 2, 3), block_offsets=[451, 7688, 7670, 2357])),
    (0x9386f8, 16, '.rodata', 'consensus', 'jump_table', '0x59f73d0',
     'LLVM 4-entry relative switch jump table for 0x59f73d0 (0x9386f8)',
     dict(classes=(0, 1, 2, 3), block_offsets=[2403, 7760, 7742, 2511])),
    (0x938708, 16, '.rodata', 'consensus', 'jump_table', '0x59f73d0',
     'LLVM 4-entry relative switch jump table for 0x59f73d0 (0x938708)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1215, 7652, 7634, 1499])),
    (0x938718, 16, '.rodata', 'consensus', 'jump_table', '0x59f73d0',
     'LLVM 4-entry relative switch jump table for 0x59f73d0 (0x938718)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1542, 7724, 7706, 2445])),
    (0x938728, 24, '.rodata', 'consensus', 'jump_table', '0x59f73d0',
     'LLVM 6-entry relative switch jump table for 0x59f73d0 (0x938728)',
     dict(classes=(0, 1, 2, 3, 4, 5), block_offsets=[2496, 7801, 7778, 2743, 2521, 2678])),
    (0x938740, 16, '.rodata', 'consensus', 'jump_table', '0x59f73d0',
     'LLVM 4-entry relative switch jump table for 0x59f73d0 (0x938740)',
     dict(classes=(0, 1, 2, 3), block_offsets=[2714, 7893, 7847, 3008])),
    (0x938750, 16, '.rodata', 'consensus', 'jump_table', '0x59f73d0',
     'LLVM 4-entry relative switch jump table for 0x59f73d0 (0x938750)',
     dict(classes=(0, 1, 2, 3), block_offsets=[3056, 7933, 7913, 4542])),
    (0x938760, 16, '.rodata', 'consensus', 'jump_table', '0x59f73d0',
     'LLVM 4-entry relative switch jump table for 0x59f73d0 (0x938760)',
     dict(classes=(0, 1, 2, 3), block_offsets=[4578, 7973, 7953, 7056])),
    (0x938770, 16, '.rodata', 'consensus', 'jump_table', '0x59f73d0',
     'LLVM 4-entry relative switch jump table for 0x59f73d0 (0x938770)',
     dict(classes=(0, 1, 2, 3), block_offsets=[7107, 8013, 7993, 4329])),
    (0x938780, 16, '.rodata', 'consensus', 'jump_table', '0x59f73d0',
     'LLVM 4-entry relative switch jump table for 0x59f73d0 (0x938780)',
     dict(classes=(0, 1, 2, 3), block_offsets=[2559, 7870, 7824, 2753])),
    (0x939740, 184, '.rodata', 'consensus', 'jump_table', '0x5a72eb0',
     'LLVM 46-entry relative switch jump table for 0x5a72eb0 (0x939740)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45), block_offsets=[39, 3206, 2792, 2888, 2080, 3615, 3993, 3158, 4137, 2617, 4089, 2032, 2373, 3711, 1590, 2840, 1129, 3302, 4041, 5194, 3567, 3663, 4630, 5548, 2713, 2665, 6372, 803, 5830, 6061, 4185, 3254, 4233, 1872, 851, 645, 724, 571, 6109, 4912, 2159, 3350, 5469, 301, 1411, 4328])),
    (0x9398b0, 16, '.rodata', 'consensus', 'jump_table', '0x5a77350',
     'LLVM 4-entry relative switch jump table for 0x5a77350 (0x9398b0)',
     dict(classes=(0, 1, 2, 3), block_offsets=[66, 5802, 5789, 193])),
    (0x9398c0, 16, '.rodata', 'consensus', 'jump_table', '0x5a77350',
     'LLVM 4-entry relative switch jump table for 0x5a77350 (0x9398c0)',
     dict(classes=(0, 1, 2, 3), block_offsets=[243, 5866, 5851, 1794])),
    (0x9398d0, 16, '.rodata', 'consensus', 'jump_table', '0x5a77350',
     'LLVM 4-entry relative switch jump table for 0x5a77350 (0x9398d0)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1839, 5961, 5941, 879])),
    (0x9398e0, 20, '.rodata', 'consensus', 'jump_table', '0x5a77350',
     'LLVM 5-entry relative switch jump table for 0x5a77350 (0x9398e0)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[998, 5833, 5815, 1380, 1617])),
    (0x9398f4, 16, '.rodata', 'consensus', 'jump_table', '0x5a77350',
     'LLVM 4-entry relative switch jump table for 0x5a77350 (0x9398f4)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1659, 5926, 5896, 3606])),
    (0x939904, 16, '.rodata', 'consensus', 'jump_table', '0x5a77350',
     'LLVM 4-entry relative switch jump table for 0x5a77350 (0x939904)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1422, 5911, 5881, 1534])),
    (0x939914, 16, '.rodata', 'consensus', 'jump_table', '0x5a79730',
     'LLVM 4-entry relative switch jump table for 0x5a79730 (0x939914)',
     dict(classes=(0, 1, 2, 3), block_offsets=[68, 5410, 5397, 142])),
    (0x939924, 20, '.rodata', 'consensus', 'jump_table', '0x5a79730',
     'LLVM 5-entry relative switch jump table for 0x5a79730 (0x939924)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[184, 5423, 5441, 982, 3021])),
    (0x939938, 16, '.rodata', 'consensus', 'jump_table', '0x5a79730',
     'LLVM 4-entry relative switch jump table for 0x5a79730 (0x939938)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1029, 5487, 5469, 1496])),
    (0x939948, 16, '.rodata', 'consensus', 'jump_table', '0x5a79730',
     'LLVM 4-entry relative switch jump table for 0x5a79730 (0x939948)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1543, 5528, 5505, 2140])),
    (0x939958, 16, '.rodata', 'consensus', 'jump_table', '0x5a7b2c0',
     'LLVM 4-entry relative switch jump table for 0x5a7b2c0 (0x939958)',
     dict(classes=(0, 1, 2, 3), block_offsets=[52, 173, 160, 69])),
    (0x939968, 16, '.rodata', 'consensus', 'jump_table', '0x5a7b2c0',
     'LLVM 4-entry relative switch jump table for 0x5a7b2c0 (0x939968)',
     dict(classes=(0, 1, 2, 3), block_offsets=[101, 204, 186, 111])),
    (0x939978, 16, '.rodata', 'consensus', 'jump_table', '0x5a7b2c0',
     'LLVM 4-entry relative switch jump table for 0x5a7b2c0 (0x939978)',
     dict(classes=(0, 1, 2, 3), block_offsets=[138, 240, 222, 150])),
    (0x939988, 36, '.rodata', 'consensus', 'jump_table', '0x5a7b2c0',
     'LLVM 9-entry relative switch jump table for 0x5a7b2c0 (0x939988)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8), block_offsets=[1300, 1939, 1607, 1740, 1433, 2333, 2511, 1902, 2711])),
    (0x9399ac, 16, '.rodata', 'consensus', 'jump_table', '0x5a7d380',
     'LLVM 4-entry relative switch jump table for 0x5a7d380 (0x9399ac)',
     dict(classes=(0, 1, 2, 3), block_offsets=[52, 170, 157, 57])),
    (0x9399bc, 16, '.rodata', 'consensus', 'jump_table', '0x5a7d380',
     'LLVM 4-entry relative switch jump table for 0x5a7d380 (0x9399bc)',
     dict(classes=(0, 1, 2, 3), block_offsets=[87, 201, 183, 99])),
    (0x9399cc, 16, '.rodata', 'consensus', 'jump_table', '0x5a7d380',
     'LLVM 4-entry relative switch jump table for 0x5a7d380 (0x9399cc)',
     dict(classes=(0, 1, 2, 3), block_offsets=[129, 237, 219, 145])),
    (0x9399dc, 16, '.rodata', 'consensus', 'jump_table', '0x5a7dce0',
     'LLVM 4-entry relative switch jump table for 0x5a7dce0 (0x9399dc)',
     dict(classes=(0, 1, 2, 3), block_offsets=[1084, 151, 138, 63])),
    (0x9399ec, 16, '.rodata', 'consensus', 'jump_table', '0x5a7dce0',
     'LLVM 4-entry relative switch jump table for 0x5a7dce0 (0x9399ec)',
     dict(classes=(0, 1, 2, 3), block_offsets=[87, 182, 164, 96])),
    (0x9399fc, 16, '.rodata', 'consensus', 'jump_table', '0x5a7dce0',
     'LLVM 4-entry relative switch jump table for 0x5a7dce0 (0x9399fc)',
     dict(classes=(0, 1, 2, 3), block_offsets=[120, 218, 200, 129])),
    (0x93a17c, 1, '.rodata', 'consensus', 'rodata_lit', '0x5a72eb0',
     "string literal '}' (0x93a17c)",
     dict(needle=b'}')),
    (0x93a998, 11, '.rodata', 'consensus', 'rodata_lit', '0x5a79730',
     "string literal 'async_loadp' (0x93a998)",
     dict(needle=b'async_loadp')),
    (0x93af6e, 24, '.rodata', 'consensus', 'rodata_lit', '0x5a71ee0',
     "pointer-reached string literal 'heartbeat_jailing_config' (0x93af6e)",
     dict(needle=b'heartbeat_jailing_config', pointer_reached=True)),
    (0x93b1d7, 21, '.rodata', 'consensus', 'rodata_lit', '0x5a71ee0',
     "string literal 'validator_latency_ema' (0x93b1d7)",
     dict(needle=b'validator_latency_ema')),
    (0x93b219, 13, '.rodata', 'consensus', 'rodata_lit', '0x59f73d0',
     "string literal 'Peer response' (0x93b219)",
     dict(needle=b'Peer response')),
    (0x93b226, 14, '.rodata', 'consensus', 'rodata_lit', '0x59f73d0',
     "string literal 'Peer timed out' (0x93b226)",
     dict(needle=b'Peer timed out')),
    (0x93b234, 25, '.rodata', 'consensus', 'rodata_lit', '0x5a79730',
     "string literal 'rpc_clone_main_validators' (0x93b234)",
     dict(needle=b'rpc_clone_main_validators')),
    (0x93b24d, 20, '.rodata', 'consensus', 'rodata_lit', '0x5a79730',
     "string literal 'rpc_client_get_peers' (0x93b24d)",
     dict(needle=b'rpc_client_get_peers')),
    (0x93b5c1, 17, '.rodata', 'consensus', 'rodata_lit', '0x2afa140',
     "string literal 'server_is_node_ip' (0x93b5c1)",
     dict(needle=b'server_is_node_ip')),
    (0x93b5d2, 19, '.rodata', 'consensus', 'rodata_lit', '0x5a77350',
     "string literal 'Incoming tcp stream' (0x93b5d2)",
     dict(needle=b'Incoming tcp stream')),
    (0x93b5e5, 20, '.rodata', 'consensus', 'rodata_lit', '0x5a77350',
     "string literal 'Received rpc request' (0x93b5e5)",
     dict(needle=b'Received rpc request')),
    (0x93b5f9, 17, '.rodata', 'consensus', 'rodata_lit', '0x5a77350',
     "string literal 'Outbound response' (0x93b5f9)",
     dict(needle=b'Outbound response')),
    (0x93b60a, 23, '.rodata', 'consensus', 'rodata_lit', '0x5a77350',
     "string literal 'send consensus rpc resp' (0x93b60a)",
     dict(needle=b'send consensus rpc resp')),
    (0x93b621, 19, '.rodata', 'consensus', 'rodata_lit', '0x5a77350',
     "string literal 'Dropping tcp stream' (0x93b621)",
     dict(needle=b'Dropping tcp stream')),
    (0x93b634, 27, '.rodata', 'consensus', 'rodata_lit', '0x5a77350',
     "string literal 'Failed to send tcp response' (0x93b634)",
     dict(needle=b'Failed to send tcp response')),
    (0x93b64f, 20, '.rodata', 'consensus', 'rodata_lit', '0x5a77350',
     "string literal 'consensus_handle_rpc' (0x93b64f)",
     dict(needle=b'consensus_handle_rpc')),
    (0x93b663, 24, '.rodata', 'consensus', 'rodata_lit', '0x5a77350',
     "string literal 'Rpc connection timed out' (0x93b663)",
     dict(needle=b'Rpc connection timed out')),
    (0x93b694, 27, '.rodata', 'consensus', 'rodata_lit', '0x5a794a0',
     "string literal 'consensus_override_fraction' (0x93b694)",
     dict(needle=b'consensus_override_fraction')),
    (0x93b6af, 25, '.rodata', 'consensus', 'rodata_lit', '0x5a7b2c0',
     "string literal 'tx_hash_to_seq_num remove' (0x93b6af)",
     dict(needle=b'tx_hash_to_seq_num remove')),
    (0x93b6c8, 21, '.rodata', 'consensus', 'rodata_lit', '0x5a7b2c0',
     "string literal 'Rpc requester request' (0x93b6c8)",
     dict(needle=b'Rpc requester request')),
    (0x93b6dd, 22, '.rodata', 'consensus', 'rodata_lit', '0x5a79730',
     "string literal 'Rpc requester response' (0x93b6dd)",
     dict(needle=b'Rpc requester response')),
    (0x93b707, 19, '.rodata', 'consensus', 'rodata_lit', '0x5a7c4d0',
     "string literal 'send_to_destination' (0x93b707)",
     dict(needle=b'send_to_destination')),
    (0x93b71a, 21, '.rodata', 'consensus', 'rodata_lit', '0x5a7c7d0',
     "string literal 'external_tx_forwarder' (0x93b71a)",
     dict(needle=b'external_tx_forwarder')),
    (0x93b72f, 18, '.rodata', 'consensus', 'rodata_lit', '0x5a7c7d0',
     "string literal 'external_tx_recver' (0x93b72f)",
     dict(needle=b'external_tx_recver')),
    (0x93b741, 25, '.rodata', 'consensus', 'rodata_lit', '0x5a7d380',
     "string literal 'tx_hash_to_seq_num insert' (0x93b741)",
     dict(needle=b'tx_hash_to_seq_num insert')),
    (0x93b75a, 29, '.rodata', 'consensus', 'rodata_lit', '0x5a7dce0',
     "string literal 'consensus forward external tx' (0x93b75a)",
     dict(needle=b'consensus forward external tx')),
    (0x93b777, 20, '.rodata', 'consensus', 'rodata_lit', '0x5a7dce0',
     "string literal 'forward_external_txs' (0x93b777)",
     dict(needle=b'forward_external_txs')),
    (0x93b78b, 15, '.rodata', 'consensus', 'rodata_lit', '0x5a7e360',
     "string literal 'node_ip_updater' (0x93b78b)",
     dict(needle=b'node_ip_updater')),
    (0x93b79a, 27, '.rodata', 'consensus', 'rodata_lit', '0x5a7e540',
     "string literal 'unprocessed_validator_to_ip' (0x93b79a)",
     dict(needle=b'unprocessed_validator_to_ip')),
    (0x93b7b5, 31, '.rodata', 'consensus', 'rodata_lit', '0x5a7e540',
     "string literal 'connecting_new_ip_copy_node_ips' (0x93b7b5)",
     dict(needle=b'connecting_new_ip_copy_node_ips')),
    (0x93b7d4, 26, '.rodata', 'consensus', 'rodata_lit', '0x5a7e540',
     "string literal 'remove_inactive_validators' (0x93b7d4)",
     dict(needle=b'remove_inactive_validators')),
    (0x93b7ee, 86, '.rodata', 'consensus', 'rodata_lit', '0x5a7e540',
     "string literal 'Home validator has left the active set. M...' (0x93b7ee)",
     dict(needle=b'Home validator has left the active set. May not have enough stake to be in active set.')),
    (0x93b844, 6, '.rodata', 'consensus', 'rodata_lit', '0x5a7e540',
     "string literal 'insert' (0x93b844)",
     dict(needle=b'insert')),
    (0x93b84a, 9, '.rodata', 'consensus', 'rodata_lit', '0x5a7f3a0',
     "string literal 'broadcast' (0x93b84a)",
     dict(needle=b'broadcast')),
    (0x93b853, 28, '.rodata', 'consensus', 'rodata_lit', '0x59f73d0',
     "string literal 'make_rpc_request_get_node_ip' (0x93b853)",
     dict(needle=b'make_rpc_request_get_node_ip')),
    (0x93c25d, 5, '.rodata', 'consensus', 'rodata_lit', '0x5aa79f0',
     "string literal 'Proof' (0x93c25d)",
     dict(needle=b'Proof')),
    (0x93c262, 12, '.rodata', 'consensus', 'rodata_lit', '0x5aa79f0',
     "string literal 'signed_block' (0x93c262)",
     dict(needle=b'signed_block')),
    (0x93c26e, 12, '.rodata', 'consensus', 'rodata_lit', '0x5aa79f0',
     "string literal 'commit_proof' (0x93c26e)",
     dict(needle=b'commit_proof')),
    (0x93c2ba, 6, '.rodata', 'consensus', 'rodata_lit', '0x5aaa380',
     "string literal 'Signed' (0x93c2ba)",
     dict(needle=b'Signed')),
    (0x93c2c0, 9, '.rodata', 'consensus', 'rodata_lit', '0x5aaa380',
     "string literal 'signature' (0x93c2c0)",
     dict(needle=b'signature')),
    (0x93c2c9, 7, '.rodata', 'consensus', 'rodata_lit', '0x5aaa380',
     "string literal 'content' (0x93c2c9)",
     dict(needle=b'content')),
    (0x93ebb7, 25, '.rodata', 'consensus', 'rodata_lit', '0x5b2b150',
     "string literal 'firewall_filtered_get_fln' (0x93ebb7)",
     dict(needle=b'firewall_filtered_get_fln')),
    (0x93ebd0, 131, '.rodata', 'consensus', 'rodata_lit', '0x5b2b150',
     'format_args! template (0x93ebd0)',
     dict(needle=b'\x14Node IPs missing in \xc0\x1b, defaulting to untrusted: \xc1 \x00\x80`J. Update this file ASAP to avoid excessive timeouts and potential jailing.\x00')),
    (0x93ec53, 34, '.rodata', 'consensus', 'rodata_lit', '0x5b7bc60',
     "string literal 'firewall_filtered_check_is_blocked' (0x93ec53)",
     dict(needle=b'firewall_filtered_check_is_blocked')),
    (0x6411208, 24, '.data.rel.ro', 'consensus', 'relro_loc', '0x2e11b00',
     'core::panic::Location global_constants/src/aws_name.rs:213:29 (0x6411208)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4507729}], loc_key='loc_aws_name')),
    (0x64314d0, 16, '.data.rel.ro', 'consensus', 'relro_str_slice', '0x24b7920',
     "&'static str fat pointer (len=19) (0x64314d0)",
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 6222168}], str_len=19)),
    (0x6451a60, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x2e1b6b0',
     'dyn Trait 1-method vtable (drop=some, size=72, align=8) (0x6451a60)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 48211088}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 48434496}], vtable_key='vt1_d1_s72_a8')),
    (0x6451c48, 16, '.data.rel.ro', 'consensus', 'relro_str_slice', '0x2e1fe30',
     "&'static str fat pointer (len=19) (0x6451c48)",
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 6386331}], str_len=19)),
    (0x649e9a8, 24, '.data.rel.ro', 'consensus', 'relro_loc', '0x4ec7b10',
     'core::panic::Location .../indexmap/src/map/core.rs:249:25 (0x649e9a8)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4404915}], loc_key='loc_indexmap_core')),
    (0x649fa68, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x4faf560',
     'dyn Trait 1-method vtable (drop=some, size=136, align=8) (0x649fa68)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 83056480}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 83556800}], vtable_key='vt1_d1_s136_a8')),
    (0x649fe38, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x4fb5970',
     'dyn Trait 1-method vtable (drop=none, size=72, align=8) (0x649fe38)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 83572320}], vtable_key='vt1_d0_s72_a8')),
    (0x649fe58, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x4fb5970',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x649fe58)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 93592496}], vtable_key='vt1_d0_s8_a8')),
    (0x649fe78, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x4f0dd90',
     'dyn Trait 1-method vtable (drop=some, size=8, align=8) (0x649fe78)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 83054944}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 95058416}], vtable_key='vt1_d1_s8_a8')),
    (0x649fe98, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x4f0dd90',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x649fe98)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 94558096}], vtable_key='vt1_d0_s8_a8')),
    (0x649feb8, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x4f0dcb0',
     'dyn Trait 1-method vtable (drop=some, size=376, align=8) (0x649feb8)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 83057520}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 83581296}], vtable_key='vt1_d1_s376_a8')),
    (0x649fed8, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x4f0dcb0',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x649fed8)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 93587152}], vtable_key='vt1_d0_s8_a8')),
    (0x64b5b48, 24, '.data.rel.ro', 'consensus', 'relro_loc', '0x5a79730',
     'core::panic::Location .../futures-util/src/future/select_ok.rs:38:5 (0x64b5b48)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4453824}], loc_key='loc_select_ok')),
    (0x64b6738, 40, '.data.rel.ro', 'consensus', 'relro_vtable', '0x595cb30',
     'dyn Trait 2-method vtable (drop=none, size=8, align=8) (0x64b6738)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 93605840}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 93586448}], vtable_key='vt2_d0_s8_a8')),
    (0x64b6a00, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x59406d0',
     'dyn Trait 1-method vtable (drop=none, size=16, align=8) (0x64b6a00)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 93746656}], vtable_key='vt1_d0_s16_a8')),
    (0x64b6a40, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x59406d0',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x64b6a40)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 93748096}], vtable_key='vt1_d0_s8_a8')),
    (0x64b6a60, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x59406d0',
     'dyn Trait 1-method vtable (drop=none, size=32, align=1) (0x64b6a60)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 93746352}], vtable_key='vt1_d0_s32_a1')),
    (0x64b6a80, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x59406d0',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x64b6a80)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 81368336}], vtable_key='vt1_d0_s8_a8')),
    (0x64b6aa0, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x5966290',
     'dyn Trait 1-method vtable (drop=some, size=104, align=8) (0x64b6aa0)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 93663808}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 93741248}], vtable_key='vt1_d1_s104_a8')),
    (0x64b6ac0, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x5966290',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x64b6ac0)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 81373056}], vtable_key='vt1_d0_s8_a8')),
    (0x64b6b20, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x5941bb0',
     'dyn Trait 1-method vtable (drop=some, size=24, align=8) (0x64b6b20)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 93684624}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 95675920}], vtable_key='vt1_d1_s24_a8')),
    (0x64b6b60, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x5941bb0',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x64b6b60)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 93590896}], vtable_key='vt1_d0_s8_a8')),
    (0x64b6c80, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x5941570',
     'dyn Trait 1-method vtable (drop=some, size=144, align=8) (0x64b6c80)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 93663984}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 93741712}], vtable_key='vt1_d1_s144_a8')),
    (0x64b6ca0, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x5941570',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x64b6ca0)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 81370144}], vtable_key='vt1_d0_s8_a8')),
    (0x64b6f18, 32, '.data.rel.ro', 'consensus', 'relro_empty_table', '0x595e810',
     'hashbrown empty RawTable (ctrl -> 0x450150 EMPTY_GROUP + 24 zero bytes; covers 0x64b6f18 & 0x64b6f28)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4522320}], covered_addresses=['0x64b6f18', '0x64b6f28'])),
    (0x64b89c0, 16, '.data.rel.ro', 'consensus', 'relro_str_slice', '0x5a71ee0',
     "&'static str fat pointer (len=24) (0x64b89c0)",
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 9678702}], str_len=24)),
    (0x64b8f00, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x5a7c7d0',
     'dyn Trait 1-method vtable (drop=some, size=264, align=8) (0x64b8f00)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 94612448}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 94884736}], vtable_key='vt1_d1_s264_a8')),
    (0x64b8f20, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x5a7c7d0',
     'dyn Trait 1-method vtable (drop=some, size=152, align=8) (0x64b8f20)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 94612784}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 94887136}], vtable_key='vt1_d1_s152_a8')),
    (0x64b8fa0, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x5a7e360',
     'dyn Trait 1-method vtable (drop=some, size=320, align=8) (0x64b8fa0)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 94617200}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 94889280}], vtable_key='vt1_d1_s320_a8')),
    (0x64ba480, 80, '.data.rel.ro', 'consensus', 'relro_task_vtable_80', '0x5a79730',
     'tokio::runtime::task::Vtable (7 fn ptrs + usize offsets 0x60, 0x20, 0x30) (0x64ba480)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 94986560}, {'offset': 8, 'width': 8, 'kind': 8, 'addend': 94993472}, {'offset': 16, 'width': 8, 'kind': 8, 'addend': 94993392}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 94962976}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 94970576}, {'offset': 40, 'width': 8, 'kind': 8, 'addend': 94965856}, {'offset': 48, 'width': 8, 'kind': 8, 'addend': 94994160}])),
    (0x64ba9f0, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x5aa79f0',
     'dyn Trait 1-method vtable (drop=some, size=376, align=8) (0x64ba9f0)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 94739168}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 95069056}], vtable_key='vt1_d1_s376_a8')),
    (0x64baad0, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x5aaa380',
     'dyn Trait 1-method vtable (drop=none, size=72, align=8) (0x64baad0)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 95057840}], vtable_key='vt1_d0_s72_a8')),
    (0x64baaf0, 32, '.data.rel.ro', 'consensus', 'relro_vtable', '0x5aaa380',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x64baaf0)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 93592496}], vtable_key='vt1_d0_s8_a8')),
    (0x64fdd20, 624, '.data', 'consensus', 'data_lazylock_624', '0x595cb30',
     'std::sync::LazyLock<[u8; 616]> (init -> 0x5945030, state=3 INCOMPLETE; covers 0x64fdd20, 0x64fdd28 & 0x64fdf88)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 93605936}], covered_addresses=['0x64fdd20', '0x64fdd28', '0x64fdf88'])),
]

POINTER_ONLY_SPECS = [
    (0x6453500, 96, ['consensus'], 'str_ptr_12', '0x2d48550', 'rodata', ['0x617314', '0x459520', '0x617325', '0x617330', '0x617336', '0x61733f', '0x47916a', '0x479183', '0x47919e', '0x4791b9', '0x4791d6', '0x4791f8'],
     'Rule-4 pointer-only 96-byte .data.rel.ro (str_ptr_12) for 0x2d48550 (0x6453500)'),
    (0x64c6730, 8, ['consensus'], 'local_key', '0x2cdca20', 'text', ['0x5cf32b0'],
     'Rule-4 pointer-only 8-byte .data.rel.ro (local_key) for 0x2cdca20 (0x64c6730)'),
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
    with tempfile.TemporaryDirectory(prefix=f"w5e_data_{label}_") as td:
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
            [rustc, *RUSTC_FLAGS, "--crate-name=data_closure_w5e", str(HERE / "src.rs"), "-o", str(src_o)],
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
    sel_ro = [(nm, loc_objs["loc_select_ok"].sec_bytes(i), loc_objs["loc_select_ok"].relas_for(i)) for i, nm in enumerate(loc_objs["loc_select_ok"].names) if nm.startswith(".rodata")]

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

    tv80_want = b"\x00" * 56 + struct.pack("<QQQ", 0x60, 0x20, 0x30)
    tv80_sec = relro_index.get((80, (0, 8, 16, 24, 32, 40, 48), tv80_want))
    check(tv80_sec is not None, "src.o missing 80-byte TASK_VTABLE_80")

    lazy_want = b"\x00" * 616 + struct.pack("<Q", 3)
    lazy_sec = data_index.get((624, (0,), lazy_want))
    check(lazy_sec is not None, "src.o missing 624-byte .data LazyLock<[u8; 616]>")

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
        rec_id = f"node115-w5e-data-{comp_nm}-{va:x}"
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
        elif kind == "rodata_loc_select_ok":
            needle = extra["needle"]
            check(len(needle) == size, f"size mismatch for {va:#x}")
            hit_sec = next((nm for nm, sb, _ in sel_ro if needle in sb), None)
            check(hit_sec is not None, f"loc_select_ok.o .rodata missing {va:#x}")
            comp = needle
            compiled_sec = hit_sec
            src_file = "loc_select_ok.rs"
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
        elif kind == "relro_str_slice":
            wb = struct.pack("<QQ", 0, extra["str_len"])
            nm = relro_index.get((16, (0,), wb))
            check(nm is not None, f"src.o missing &'static str fat pointer len={extra['str_len']} for {va:#x}")
            comp, compiled_sec = wb, nm
            relocs = extra["relocs"]
        elif kind == "relro_loc":
            comp, compiled_sec, src_file = loc_map[extra["loc_key"]]
            relocs = extra["relocs"]
        elif kind == "relro_empty_table":
            comp, compiled_sec = b"\x00" * 32, empty_tbl_sec
            relocs = extra["relocs"]
            if "covered_addresses" in extra:
                rec_extra["covered_addresses"] = extra["covered_addresses"]
        elif kind == "relro_task_vtable_80":
            comp, compiled_sec = tv80_want, tv80_sec
            relocs = extra["relocs"]
        elif kind == "relro_vtable":
            comp, compiled_sec = vt_map[extra["vtable_key"]]
            relocs = extra["relocs"]
        elif kind == "data_lazylock_624":
            comp, compiled_sec = lazy_want, lazy_sec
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
            "id": f"node115-w5e-ptronly-{va:x}",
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
        "components": ["consensus"],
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
            flip_pos = 616 if sec_nm == ".data" else (8 if sec_nm == ".data.rel.ro" else (sz - 1))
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
    str_i = next(i for i, r in enumerate(recs) if r["section"] == ".rodata" and "jump_table_block_offsets" not in r)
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
