#!/usr/bin/env python3
"""RE-002 #11363 node #115: Wave 5 Track B Part 2 (`action-dispatch` + `abci`) data closure verifier (pure stdlib).

Static parsing only; never executes artifacts/node/115/hl-node.
Compiles clean `#![forbid(unsafe_code)]` Rust 1.95.0 probe `src.rs` for
`x86_64-unknown-linux-gnu` twice from scratch in isolated offline temporary
directories (proving pass A == pass B determinism) with zero Cargo, zero
crates.io dependencies, and zero target byte transplantation.

Covers all 207 remaining Rule-4-eligible compiled data objects across
`action-dispatch` (#3924) and `abci` (#3923) (including 2 pointer-reached
`action-dispatch` serde enum names), strictly disjoint from both all 774
`bdf0209e0` wired shards and `data-closure-w5-115.json`, plus audits the
2 Rule-4-excluded pointer-only `.data.rel.ro` objects (32 B, 4 slots, 0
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
SHARD_REL = "research/data-windows/data-closure-w5b-115.json"
RECORDS_REL = "research/work-items/RE-002-i11363-data-closure-w5b-115/records.json"
DATA_BIN_REL = "research/work-items/RE-002-i11363-data-closure-w5b-115/data.bin"
R_X86_64_RELATIVE = 8
SOURCE_KIND = (
    "rustc 1.95.0 compiled object from committed clean-room Wave 5b data probe "
    "(src.rs, dual clean offline builds); jump-table block offsets verified "
    "against node #115; .data.rel.ro slots zeroed with .rela.dyn "
    "R_X86_64_RELATIVE audit"
)
BOUNDARY_BASIS = (
    "Complete compiled input section placed by RIP-relative relocation of a "
    "component binary-inventory function (action-dispatch, abci) or pointer reached from one"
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


def check(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(f"FAIL: {msg}")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


SHARD_SPECS = [
    (0x444d86, 40, '.rodata', 'abci', 'rodata_lit', '0x2d23610',
     "format_args! template '{} WARN >>> {} @@ {} @@ [heights: {}]\\n\\n' (0x444d86)",
     dict(needle=b'\xc0\n WARN >>> \xc0\x04 @@ \xc0\x0e @@ [heights: \xc0\x03]\n\n\x00')),
    (0x44c993, 121, '.rodata', 'abci', 'rodata_lit', '0x2d23610',
     "format_args! template 'computed abci digest at height={} {} does not match quorum value {}...' (0x44c993)",
     dict(needle=b'\x1fcomputed abci digest at height=\xc0\x01 \xc0\x1d does not match quorum value \xc0\x18. Saved state at height=\xc0\x04 to \xc0\x13 and checkpoint to \xc0\x00')),
    (0x453190, 16, '.rodata', 'action-dispatch', 'rodata_lit', '0x2c5f370',
     "string literal 'invalid deployer' (0x453190)",
     dict(needle=b'invalid deployer')),
    (0x454b30, 16, '.rodata', 'action-dispatch', 'rodata_lit', '0x514a080',
     'u64 pair [0, 28] constant (0x454b30)',
     dict(needle=b'\x00\x00\x00\x00\x00\x00\x00\x00\x1c\x00\x00\x00\x00\x00\x00\x00')),
    (0x458ca8, 8, '.rodata', 'action-dispatch', 'rodata_lit', '0x1506710',
     "format_args! template '{x:.p$}' precision-formatted f64 (0x458ca8)",
     dict(needle=b'\xe5 \x00\x00p\x01\x00\x00')),
    (0x459af8, 8, '.rodata', 'abci', 'rodata_lit', '0x3c13960',
     "string literal 'SpotMeta' (0x459af8)",
     dict(needle=b'SpotMeta')),
    (0x5eadc8, 17, '.rodata', 'abci', 'rodata_lit', '0x22ed1f0',
     "string literal 'linked abci state' (0x5eadc8)",
     dict(needle=b'linked abci state')),
    (0x5eadd9, 62, '.rodata', 'abci', 'rodata_lit', '0x2d23610',
     "string literal 'assertion failed: freeze_height >= self.l...' (0x5eadd9)",
     dict(needle=b'assertion failed: freeze_height >= self.locus.context.height()')),
    (0x5ed3b9, 2, '.rodata', 'abci', 'rodata_lit', '0x2414b20',
     "string literal 'ln' (0x5ed3b9)",
     dict(needle=b'ln')),
    (0x5ed3bb, 1, '.rodata', 'abci', 'rodata_lit', '0x2414b20',
     "string literal 'R' (0x5ed3bb)",
     dict(needle=b'R')),
    (0x5ed3bc, 1, '.rodata', 'abci', 'rodata_lit', '0x2414b20',
     "string literal 'C' (0x5ed3bc)",
     dict(needle=b'C')),
    (0x5ed3bd, 1, '.rodata', 'abci', 'rodata_lit', '0x2414b20',
     "string literal 'P' (0x5ed3bd)",
     dict(needle=b'P')),
    (0x5f41d3, 27, '.rodata', 'abci', 'rodata_lit', '0x269a1b0',
     "string literal 'computed exchange abci hash' (0x5f41d3)",
     dict(needle=b'computed exchange abci hash')),
    (0x5f41ee, 21, '.rodata', 'abci', 'rodata_lit', '0x26a2810',
     "string literal 'serialized abci state' (0x5f41ee)",
     dict(needle=b'serialized abci state')),
    (0x5f7a1c, 28, '.rodata', 'action-dispatch', 'jump_table', '0x285c300',
     'LLVM 7-entry relative switch jump table for 0x285c300 (0x5f7a1c)',
     dict(classes=(0, 1, 2, 3, 0, 1, 1), block_offsets=[112, 72, 138, 259, 112, 72, 72])),
    (0x5f7a38, 28, '.rodata', 'action-dispatch', 'jump_table', '0x285c300',
     'LLVM 7-entry relative switch jump table for 0x285c300 (0x5f7a38)',
     dict(classes=(0, 1, 2, 3, 4, 5, 1), block_offsets=[394, 88, 181, 307, 316, 286, 88])),
    (0x5fe548, 72, '.rodata', 'action-dispatch', 'jump_table', '0x29467e0',
     'LLVM 18-entry relative switch jump table for 0x29467e0 (0x5fe548)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17), block_offsets=[127, 1745, 1356, 1629, 1027, 2143, 2259, 1697, 2355, 1308, 2307, 754, 1260, 2211, 691, 1420, 455, 2073])),
    (0x5fe590, 28, '.rodata', 'action-dispatch', 'jump_table', '0x29467e0',
     'LLVM 7-entry relative switch jump table for 0x29467e0 (0x5fe590)',
     dict(classes=(0, 0, 0, 1, 2, 3, 4), block_offsets=[3621, 3621, 3621, 4897, 4827, 4931, 5128])),
    (0x5fe5ac, 72, '.rodata', 'action-dispatch', 'jump_table', '0x2947ff0',
     'LLVM 18-entry relative switch jump table for 0x2947ff0 (0x5fe5ac)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 7, 7, 3, 8, 9, 3, 10, 11, 12), block_offsets=[113, 113, 346, 409, 43, 371, 1015, 298, 72, 72, 72, 43, 810, 257, 43, 339, 148, 503])),
    (0x5fe5f4, 64, '.rodata', 'action-dispatch', 'jump_table', '0x2948700',
     'LLVM 16-entry relative switch jump table for 0x2948700 (0x5fe5f4)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15), block_offsets=[252, 1395, 1025, 1227, 733, 1558, 1742, 1306, 1820, 847, 1788, 697, 785, 1693, 642, 1178])),
    (0x5fe634, 16, '.rodata', 'action-dispatch', 'jump_table', '0x2948700',
     'LLVM 4-entry relative switch jump table for 0x2948700 (0x5fe634)',
     dict(classes=(0, 1, 2, 3), block_offsets=[2183, 2462, 2377, 2391])),
    (0x5ff58e, 54, '.rodata', 'action-dispatch', 'rodata_lit', '0x2948700',
     "string literal 'deployer label must be between 2 and 4 ch...' (0x5ff58e)",
     dict(needle=b'deployer label must be between 2 and 4 characters long')),
    (0x5ff5c4, 40, '.rodata', 'action-dispatch', 'rodata_lit', '0x2948700',
     "string literal 'deployer label cannot use canonical name' (0x5ff5c4)",
     dict(needle=b'deployer label cannot use canonical name')),
    (0x5ff5ec, 49, '.rodata', 'action-dispatch', 'rodata_lit', '0x2948700',
     "string literal 'deployer label only accepts lower case ch...' (0x5ff5ec)",
     dict(needle=b'deployer label only accepts lower case characters')),
    (0x5ff78f, 28, '.rodata', 'action-dispatch', 'rodata_lit', '0x285d440',
     "string literal 'Placing trailing stop orders' (0x5ff78f)",
     dict(needle=b'Placing trailing stop orders')),
    (0x5ff7b8, 12, '.rodata', 'action-dispatch', 'rodata_lit', '0x2bdbaa0',
     'chrono::NaiveDateTime UNIX epoch constant [0x00f6401a_u32, 0, 0] (0x5ff7b8)',
     dict(needle=b'\x1a@\xf6\x00\x00\x00\x00\x00\x00\x00\x00\x00')),
    (0x60a520, 28, '.rodata', 'action-dispatch', 'jump_table', '0x2bef7b0',
     'LLVM 7-entry relative switch jump table for 0x2bef7b0 (0x60a520)',
     dict(classes=(0, 1, 2, 3, 4, 5, 1), block_offsets=[469, 277, 544, 319, 394, 301, 277])),
    (0x60a53c, 28, '.rodata', 'action-dispatch', 'jump_table', '0x2bef7b0',
     'LLVM 7-entry relative switch jump table for 0x2bef7b0 (0x60a53c)',
     dict(classes=(0, 1, 2, 3, 4, 5, 1), block_offsets=[1091, 891, 1156, 1026, 1221, 1283, 891])),
    (0x60a730, 20, '.rodata', 'action-dispatch', 'jump_table', '0x2c202b0',
     'LLVM 5-entry relative switch jump table for 0x2c202b0 (0x60a730)',
     dict(classes=(0, 1, 2, 0, 0), block_offsets=[112, 616, 706, 112, 112])),
    (0x60a744, 20, '.rodata', 'action-dispatch', 'jump_table', '0x2c206b0',
     'LLVM 5-entry relative switch jump table for 0x2c206b0 (0x60a744)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[379, 342, 240, 515, 366])),
    (0x60ccfd, 5, '.rodata', 'abci', 'rodata_lit', '0x2c6bee0',
     "string literal 'locus' (0x60ccfd)",
     dict(needle=b'locus')),
    (0x60cd02, 9, '.rodata', 'abci', 'rodata_lit', '0x2c6bee0',
     "string literal 'perp_dexs' (0x60cd02)",
     dict(needle=b'perp_dexs')),
    (0x60cd0b, 10, '.rodata', 'abci', 'rodata_lit', '0x2c6bee0',
     "string literal 'spot_books' (0x60cd0b)",
     dict(needle=b'spot_books')),
    (0x60cd15, 13, '.rodata', 'abci', 'rodata_lit', '0x2c6bee0',
     "string literal 'agent_tracker' (0x60cd15)",
     dict(needle=b'agent_tracker')),
    (0x60cd22, 24, '.rodata', 'abci', 'rodata_lit', '0x2c6bee0',
     "string literal 'funding_distribute_guard' (0x60cd22)",
     dict(needle=b'funding_distribute_guard')),
    (0x60cd3a, 20, '.rodata', 'abci', 'rodata_lit', '0x2c6bee0',
     "string literal 'funding_update_guard' (0x60cd3a)",
     dict(needle=b'funding_update_guard')),
    (0x60cd61, 19, '.rodata', 'abci', 'rodata_lit', '0x2c6bee0',
     "string literal 'allowed_liquidators' (0x60cd61)",
     dict(needle=b'allowed_liquidators')),
    (0x60ce08, 20, '.rodata', 'abci', 'rodata_lit', '0x2c6bee0',
     "string literal 'last_hlp_cancel_time' (0x60ce08)",
     dict(needle=b'last_hlp_cancel_time')),
    (0x60ce1c, 20, '.rodata', 'abci', 'rodata_lit', '0x2c6bee0',
     "string literal 'post_only_until_time' (0x60ce1c)",
     dict(needle=b'post_only_until_time')),
    (0x60ceb5, 13, '.rodata', 'abci', 'rodata_lit', '0x2c6bee0',
     "string literal 'spot_disabled' (0x60ceb5)",
     dict(needle=b'spot_disabled')),
    (0x60cec2, 15, '.rodata', 'abci', 'rodata_lit', '0x2c6bee0',
     "string literal 'prune_agent_idx' (0x60cec2)",
     dict(needle=b'prune_agent_idx')),
    (0x60cf13, 26, '.rodata', 'abci', 'rodata_lit', '0x2c6bee0',
     "string literal 'register_token_gas_auction' (0x60cf13)",
     dict(needle=b'register_token_gas_auction')),
    (0x60cf2d, 23, '.rodata', 'abci', 'rodata_lit', '0x2c6bee0',
     "string literal 'perp_deploy_gas_auction' (0x60cf2d)",
     dict(needle=b'perp_deploy_gas_auction')),
    (0x60cf44, 28, '.rodata', 'abci', 'rodata_lit', '0x2c6bee0',
     "string literal 'spot_pair_deploy_gas_auction' (0x60cf44)",
     dict(needle=b'spot_pair_deploy_gas_auction')),
    (0x60cf6c, 23, '.rodata', 'abci', 'rodata_lit', '0x2c6bee0',
     "string literal 'begin_block_logic_guard' (0x60cf6c)",
     dict(needle=b'begin_block_logic_guard')),
    (0x60cfb9, 28, '.rodata', 'abci', 'rodata_lit', '0x2c6bee0',
     "string literal 'partial_liquidation_cooldown' (0x60cfb9)",
     dict(needle=b'partial_liquidation_cooldown')),
    (0x60cfd5, 11, '.rodata', 'abci', 'rodata_lit', '0x2c6bee0',
     "string literal 'evm_enabled' (0x60cfd5)",
     dict(needle=b'evm_enabled')),
    (0x60d02e, 24, '.rodata', 'abci', 'rodata_lit', '0x2c6bee0',
     "string literal 'hip3_stale_mark_px_guard' (0x60d02e)",
     dict(needle=b'hip3_stale_mark_px_guard')),
    (0x60d05a, 3, '.rodata', 'abci', 'rodata_lit', '0x2c6bee0',
     "string literal 'lvt' (0x60d05a)",
     dict(needle=b'lvt')),
    (0x60d05d, 13, '.rodata', 'abci', 'rodata_lit', '0x2c6bee0',
     "string literal 'hip3_no_cross' (0x60d05d)",
     dict(needle=b'hip3_no_cross')),
    (0x60d06a, 31, '.rodata', 'abci', 'rodata_lit', '0x2c6bee0',
     "string literal 'initial_usdc_evm_system_balance' (0x60d06a)",
     dict(needle=b'initial_usdc_evm_system_balance')),
    (0x60d0c3, 23, '.rodata', 'abci', 'rodata_lit', '0x2c6bee0',
     "string literal 'dex_abstraction_enabled' (0x60d0c3)",
     dict(needle=b'dex_abstraction_enabled')),
    (0x60d0e4, 3, '.rodata', 'abci', 'rodata_lit', '0x2c6bee0',
     "string literal 'pmn' (0x60d0e4)",
     dict(needle=b'pmn')),
    (0x60d2ba, 2, '.rodata', 'abci', 'rodata_lit', '0x2bbb8d0',
     "string literal 'er' (0x60d2ba)",
     dict(needle=b'er')),
    (0x60e695, 29, '.rodata', 'action-dispatch', 'rodata_lit', '0x2c56940',
     "string literal 'cannot use USDC as base token' (0x60e695)",
     dict(needle=b'cannot use USDC as base token')),
    (0x60e8f0, 20, '.rodata', 'action-dispatch', 'rodata_lit', '0x283c2d0',
     'Address::ZERO [0u8; 20] constant covering 0x60e8f0 & 0x60e900 (0x60e8f0)',
     dict(needle=b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', covered_addresses=['0x60e8f0', '0x60e900'])),
    (0x60e904, 19, '.rodata', 'action-dispatch', 'rodata_lit', '0x283c2d0',
     "string literal 'deployment disabled' (0x60e904)",
     dict(needle=b'deployment disabled')),
    (0x60e917, 28, '.rodata', 'action-dispatch', 'rodata_lit', '0x2c5f650',
     "string literal 'min staking duration not met' (0x60e917)",
     dict(needle=b'min staking duration not met')),
    (0x60e933, 28, '.rodata', 'action-dispatch', 'rodata_lit', '0x2c5f650',
     "string literal 'deployer has active outcomes' (0x60e933)",
     dict(needle=b'deployer has active outcomes')),
    (0x60ea56, 31, '.rodata', 'action-dispatch', 'rodata_lit', '0x2c78640',
     "string literal 'Staking user has no staked HYPE' covering 0x60ea56 & 0x60ea65 (0x60ea56)",
     dict(needle=b'Staking user has no staked HYPE', covered_addresses=['0x60ea56', '0x60ea65'])),
    (0x60eb5d, 3, '.rodata', 'abci', 'rodata_lit', '0x2c7d5f0',
     "string literal 'rmp' (0x60eb5d)",
     dict(needle=b'rmp')),
    (0x6167d7, 40, '.rodata', 'action-dispatch', 'rodata_lit', '0x2cfe960',
     "string literal 'Trading user is not linked to this user.' covering 0x6167d7 & 0x6167e7 (0x6167d7)",
     dict(needle=b'Trading user is not linked to this user.', covered_addresses=['0x6167d7', '0x6167e7'])),
    (0x616b07, 27, '.rodata', 'abci', 'rodata_lit', '0x2d23610',
     "string literal '/tmp/evm_db_bad_abci_digest' (0x616b07)",
     dict(needle=b'/tmp/evm_db_bad_abci_digest')),
    (0x616b22, 35, '.rodata', 'abci', 'rodata_lit', '0x2d23610',
     "string literal '/tmp/abci_state_bad_abci_digest.rmp' (0x616b22)",
     dict(needle=b'/tmp/abci_state_bad_abci_digest.rmp')),
    (0x616b45, 38, '.rodata', 'abci', 'rodata_lit', '0x2d23610',
     "string literal 'assertion failed: round > parent_round' (0x616b45)",
     dict(needle=b'assertion failed: round > parent_round')),
    (0x616b6b, 29, '.rodata', 'abci', 'rodata_lit', '0x2d23610',
     "string literal 'assertion failed: features_ok' (0x616b6b)",
     dict(needle=b'assertion failed: features_ok')),
    (0x616b88, 41, '.rodata', 'abci', 'rodata_lit', '0x2d23610',
     "string literal 'assertion failed: !self.state.is_frozen()' (0x616b88)",
     dict(needle=b'assertion failed: !self.state.is_frozen()')),
    (0x616bb1, 6, '.rodata', 'abci', 'rodata_lit', '0x2d25620',
     "string literal 'freeze' (0x616bb1)",
     dict(needle=b'freeze')),
    (0x616bb7, 22, '.rodata', 'abci', 'rodata_lit', '0x2d25620',
     "string literal 'failed to spawn thread' (0x616bb7)",
     dict(needle=b'failed to spawn thread')),
    (0x616bcd, 22, '.rodata', 'abci', 'rodata_lit', '0x2d23610',
     "string literal '%Y-%m-%dT%H:%M:%S%.3fZ' (0x616bcd)",
     dict(needle=b'%Y-%m-%dT%H:%M:%S%.3fZ')),
    (0x616be3, 31, '.rodata', 'abci', 'rodata_lit', '0x2d23610',
     "string literal 'new abci digests reached quorum' (0x616be3)",
     dict(needle=b'new abci digests reached quorum')),
    (0x79ae40, 368, '.rodata', 'action-dispatch', 'jump_table', '0x36c3030',
     'LLVM 92-entry relative switch jump table for 0x36c3030 (0x79ae40)',
     dict(classes=(0, 1, 2, 3, 3, 1, 1, 1, 1, 1, 1, 1, 4, 1, 5, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 6, 1, 1, 1, 1, 1, 1, 1, 7, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1), block_offsets=[114, 65, 132, 85, 85, 65, 65, 65, 65, 65, 65, 65, 96, 65, 174, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 150, 65, 65, 65, 65, 65, 65, 65, 37, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65])),
    (0x7a15e5, 3, '.rodata', 'abci', 'rodata_lit', '0x38dbd80',
     "string literal 'rmp' (0x7a15e5)",
     dict(needle=b'rmp')),
    (0x7b9f36, 3, '.rodata', 'abci', 'rodata_lit', '0x3c13960',
     "string literal 'ust' (0x7b9f36)",
     dict(needle=b'ust')),
    (0x7b9f39, 3, '.rodata', 'abci', 'rodata_lit', '0x3d2edf0',
     "string literal 'chn' (0x7b9f39)",
     dict(needle=b'chn')),
    (0x7baa7c, 3, '.rodata', 'abci', 'rodata_lit', '0x3c13960',
     "string literal 'eec' (0x7baa7c)",
     dict(needle=b'eec')),
    (0x7bacf8, 12, '.rodata', 'abci', 'rodata_lit', '0x3c13960',
     "string literal 'AgentTracker' (0x7bacf8)",
     dict(needle=b'AgentTracker')),
    (0x7bb148, 17, '.rodata', 'abci', 'rodata_lit', '0x3c13960',
     "string literal 'SpotClearinghouse' (0x7bb148)",
     dict(needle=b'SpotClearinghouse')),
    (0x7bb38c, 19, '.rodata', 'action-dispatch', 'rodata_lit', '0x2c5f370',
     "string literal 'deployment disabled' (0x7bb38c)",
     dict(needle=b'deployment disabled')),
    (0x7bb39f, 24, '.rodata', 'action-dispatch', 'rodata_lit', '0x2c5f370',
     "string literal 'invalid outcome deployer' (0x7bb39f)",
     dict(needle=b'invalid outcome deployer')),
    (0x7bb3b7, 20, '.rodata', 'action-dispatch', 'rodata_lit', '0x2c5f370',
     "string literal 'duplicate venue name' (0x7bb3b7)",
     dict(needle=b'duplicate venue name')),
    (0x7bb3cb, 17, '.rodata', 'action-dispatch', 'rodata_lit', '0x2c5f370',
     "string literal 'already activated' (0x7bb3cb)",
     dict(needle=b'already activated')),
    (0x7bb504, 10, '.rodata', 'abci', 'rodata_lit', '0x3c13960',
     "string literal 'FeeTracker' (0x7bb504)",
     dict(needle=b'FeeTracker')),
    (0x7bc5fe, 41, '.rodata', 'action-dispatch', 'rodata_lit', '0x25d5bb0',
     "string literal 'must have szDecimals <= weiDecimals <= 10' (0x7bc5fe)",
     dict(needle=b'must have szDecimals <= weiDecimals <= 10')),
    (0x7bf998, 96, '.rodata', 'action-dispatch', 'jump_table', '0x3fbb2a0',
     'LLVM 24-entry relative switch jump table for 0x3fbb2a0 (0x7bf998)',
     dict(classes=(0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 3, 0, 0, 0, 4, 3, 3, 3, 3, 3, 5, 3, 1), block_offsets=[260, 260, 260, 260, 260, 260, 260, 260, 77, 77, 106, 238, 260, 260, 260, 206, 238, 238, 238, 238, 238, 317, 238, 77])),
    (0x7c62a0, 30, '.rodata', 'abci', 'rodata_lit', '0x452aab0',
     "string literal 'asked to exit when not entered' (0x7c62a0)",
     dict(needle=b'asked to exit when not entered')),
    (0x7c75c0, 24, '.rodata', 'action-dispatch', 'jump_table', '0x4200d90',
     'LLVM 6-entry relative switch jump table for 0x4200d90 (0x7c75c0)',
     dict(classes=(0, 1, 2, 3, 4, 5), block_offsets=[117, 78, 105, 109, 101, 113])),
    (0x7c7608, 20, '.rodata', 'action-dispatch', 'jump_table', '0x4210fa0',
     'LLVM 5-entry relative switch jump table for 0x4210fa0 (0x7c7608)',
     dict(classes=(0, 1, 2, 3, 2), block_offsets=[928, 919, 905, 912, 905])),
    (0x7c87ef, 20, '.rodata', 'action-dispatch', 'rodata_lit', '0x283ca00',
     '20-byte \'"\' quote-fill constant covering 0x7c87ef & 0x7c87ff (0x7c87ef)',
     dict(needle=b'""""""""""""""""""""', covered_addresses=['0x7c87ef', '0x7c87ff'])),
    (0x7c9820, 40, '.rodata', 'action-dispatch', 'rodata_lit', '0x4210fa0',
     'usize[5] length/size table [128, 120, 136, 152, 136] (0x7c9820)',
     dict(needle=b'\x80\x00\x00\x00\x00\x00\x00\x00x\x00\x00\x00\x00\x00\x00\x00\x88\x00\x00\x00\x00\x00\x00\x00\x98\x00\x00\x00\x00\x00\x00\x00\x88\x00\x00\x00\x00\x00\x00\x00')),
    (0x7d310d, 11, '.rodata', 'action-dispatch', 'rodata_lit', '0x44daf80',
     "format_args! template '0x{x:0>64}' (0x7d310d)",
     dict(needle=b'\x020x\xc30\x00\x00(@\x00\x00')),
    (0x7d3118, 186, '.rodata', 'action-dispatch', 'rodata_lit', '0x44daf80',
     'bs58::Alphabet::BITCOIN 186-byte decode[128]+encode[58] table (0x7d3118)',
     dict(needle=b'\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x00\x01\x02\x03\x04\x05\x06\x07\x08\xff\xff\xff\xff\xff\xff\xff\t\n\x0b\x0c\r\x0e\x0f\x10\xff\x11\x12\x13\x14\x15\xff\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f \xff\xff\xff\xff\xff\xff!"#$%&\'()*+\xff,-./0123456789\xff\xff\xff\xff\xff123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz')),
    (0x7d3def, 65, '.rodata', 'abci', 'rodata_lit', '0x452aab0',
     "string literal 'can call blocking only when running on th...' (0x7d3def)",
     dict(needle=b'can call blocking only when running on the multi-threaded runtime')),
    (0x7d3e30, 37, '.rodata', 'abci', 'rodata_lit', '0x452aab0',
     "string literal 'assertion failed: core.park.is_some()' (0x7d3e30)",
     dict(needle=b'assertion failed: core.park.is_some()')),
    (0x914de4, 60, '.rodata', 'action-dispatch', 'jump_table', '0x4d8e0a0',
     'LLVM 15-entry relative switch jump table for 0x4d8e0a0 (0x914de4)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14), block_offsets=[31, 1149, 773, 898, 395, 1275, 1527, 1024, 1775, 647, 1653, 270, 521, 1401, 157])),
    (0x914eb8, 368, '.rodata', 'action-dispatch', 'jump_table', '0x4d90ba0',
     'LLVM 92-entry relative switch jump table for 0x4d90ba0 (0x914eb8)',
     dict(classes=(0, 1, 2, 3, 4, 1, 1, 5, 1, 1, 6, 1, 7, 8, 9, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 10, 11, 10, 12, 13, 1, 1, 14, 15, 16, 1, 1, 1, 1, 1, 1, 1, 17, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 0, 1, 1, 1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 18, 1, 1), block_offsets=[83, 65, 201, 303, 167, 65, 65, 286, 65, 65, 142, 65, 159, 239, 125, 65, 65, 65, 83, 65, 65, 65, 65, 65, 65, 65, 65, 65, 83, 65, 65, 65, 65, 65, 65, 117, 231, 117, 348, 370, 65, 65, 269, 331, 353, 65, 65, 65, 65, 65, 65, 65, 37, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 83, 65, 83, 65, 65, 65, 83, 83, 65, 65, 65, 65, 65, 65, 65, 65, 65, 375, 65, 65])),
    (0x915028, 368, '.rodata', 'action-dispatch', 'jump_table', '0x4d90d40',
     'LLVM 92-entry relative switch jump table for 0x4d90d40 (0x915028)',
     dict(classes=(0, 1, 2, 3, 4, 1, 1, 5, 1, 1, 6, 1, 7, 8, 9, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 10, 11, 10, 12, 13, 1, 1, 14, 15, 16, 1, 1, 1, 1, 1, 1, 1, 17, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 0, 1, 1, 1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 18, 1, 1), block_offsets=[83, 65, 201, 303, 167, 65, 65, 286, 65, 65, 142, 65, 159, 239, 125, 65, 65, 65, 83, 65, 65, 65, 65, 65, 65, 65, 65, 65, 83, 65, 65, 65, 65, 65, 65, 117, 231, 117, 348, 370, 65, 65, 269, 331, 353, 65, 65, 65, 65, 65, 65, 65, 37, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 83, 65, 83, 65, 65, 65, 83, 83, 65, 65, 65, 65, 65, 65, 65, 65, 65, 375, 65, 65])),
    (0x915b34, 368, '.rodata', 'action-dispatch', 'jump_table', '0x4e0fd10',
     'LLVM 92-entry relative switch jump table for 0x4e0fd10 (0x915b34)',
     dict(classes=(0, 0, 1, 2, 3, 0, 0, 4, 0, 0, 5, 0, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 10, 0, 0, 11, 12, 11, 13, 14, 15, 0, 16, 17, 18, 0, 0, 0, 19, 0, 0, 20, 21, 0, 0, 0, 0, 22, 0, 23, 0, 0, 24, 0, 0, 0, 0, 0, 25, 26, 0, 27, 0, 0, 0, 28, 0, 0, 0, 29, 0, 30, 31, 0, 0, 0, 0, 0, 32, 33, 34, 35), block_offsets=[77, 77, 321, 635, 371, 77, 77, 656, 77, 77, 434, 77, 522, 572, 476, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 455, 77, 77, 551, 77, 77, 107, 782, 107, 363, 178, 236, 77, 677, 698, 740, 77, 77, 77, 342, 77, 77, 530, 45, 77, 77, 77, 77, 186, 77, 761, 77, 77, 157, 77, 77, 77, 77, 77, 215, 413, 77, 392, 77, 77, 77, 136, 77, 77, 77, 115, 77, 593, 614, 77, 77, 77, 77, 77, 719, 207, 852, 831])),
    (0x915ca4, 368, '.rodata', 'action-dispatch', 'jump_table', '0x4e10080',
     'LLVM 92-entry relative switch jump table for 0x4e10080 (0x915ca4)',
     dict(classes=(0, 0, 1, 2, 3, 0, 0, 4, 0, 0, 5, 0, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 10, 0, 0, 11, 12, 11, 13, 14, 15, 0, 16, 17, 18, 0, 0, 0, 19, 0, 0, 20, 21, 0, 0, 0, 0, 22, 0, 23, 0, 0, 24, 0, 0, 0, 0, 0, 25, 26, 0, 27, 0, 0, 0, 28, 0, 0, 0, 29, 0, 30, 31, 0, 0, 0, 0, 0, 32, 33, 34, 35), block_offsets=[77, 77, 321, 635, 371, 77, 77, 656, 77, 77, 434, 77, 522, 572, 476, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 455, 77, 77, 551, 77, 77, 107, 782, 107, 363, 178, 236, 77, 677, 698, 740, 77, 77, 77, 342, 77, 77, 530, 45, 77, 77, 77, 77, 186, 77, 761, 77, 77, 157, 77, 77, 77, 77, 77, 215, 413, 77, 392, 77, 77, 77, 136, 77, 77, 77, 115, 77, 593, 614, 77, 77, 77, 77, 77, 719, 207, 852, 831])),
    (0x9170f4, 14, '.rodata', 'action-dispatch', 'rodata_lit', '0x4d8e0a0',
     "pointer-reached serde enum name 'FActionSuccess' (0x9170f4)",
     dict(needle=b'FActionSuccess', pointer_reached=True)),
    (0x918740, 27, '.rodata', 'abci', 'rodata_lit', '0x4e34320',
     "string literal 'computed exchange abci hash' (0x918740)",
     dict(needle=b'computed exchange abci hash')),
    (0x91875b, 21, '.rodata', 'abci', 'rodata_lit', '0x4e4a960',
     "string literal 'serialized abci state' (0x91875b)",
     dict(needle=b'serialized abci state')),
    (0x919ce8, 28, '.rodata', 'action-dispatch', 'jump_table', '0x50a4f80',
     'LLVM 7-entry relative switch jump table for 0x50a4f80 (0x919ce8)',
     dict(classes=(0, 1, 2, 3, 0, 1, 1), block_offsets=[112, 72, 138, 259, 112, 72, 72])),
    (0x919d04, 28, '.rodata', 'action-dispatch', 'jump_table', '0x50a4f80',
     'LLVM 7-entry relative switch jump table for 0x50a4f80 (0x919d04)',
     dict(classes=(0, 1, 2, 3, 4, 5, 1), block_offsets=[394, 88, 181, 307, 316, 286, 88])),
    (0x919d20, 28, '.rodata', 'action-dispatch', 'jump_table', '0x50a53b0',
     'LLVM 7-entry relative switch jump table for 0x50a53b0 (0x919d20)',
     dict(classes=(0, 1, 2, 3, 0, 1, 1), block_offsets=[112, 72, 138, 259, 112, 72, 72])),
    (0x919d3c, 28, '.rodata', 'action-dispatch', 'jump_table', '0x50a53b0',
     'LLVM 7-entry relative switch jump table for 0x50a53b0 (0x919d3c)',
     dict(classes=(0, 1, 2, 3, 4, 5, 1), block_offsets=[394, 88, 181, 307, 316, 286, 88])),
    (0x91e328, 72, '.rodata', 'action-dispatch', 'jump_table', '0x52564e0',
     'LLVM 18-entry relative switch jump table for 0x52564e0 (0x91e328)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 7, 7, 3, 8, 9, 3, 10, 11, 12), block_offsets=[113, 113, 346, 409, 43, 371, 991, 298, 72, 72, 72, 43, 810, 257, 43, 339, 148, 503])),
    (0x91e370, 72, '.rodata', 'action-dispatch', 'jump_table', '0x5256bd0',
     'LLVM 18-entry relative switch jump table for 0x5256bd0 (0x91e370)',
     dict(classes=(0, 0, 1, 2, 3, 4, 5, 6, 7, 7, 7, 3, 8, 9, 3, 10, 11, 12), block_offsets=[113, 113, 346, 409, 43, 371, 991, 298, 72, 72, 72, 43, 810, 257, 43, 339, 148, 503])),
    (0x91f3a5, 28, '.rodata', 'action-dispatch', 'rodata_lit', '0x514a080',
     "string literal 'Placing trailing stop orders' (0x91f3a5)",
     dict(needle=b'Placing trailing stop orders')),
    (0x924450, 64, '.rodata', 'action-dispatch', 'jump_table', '0x5439240',
     'LLVM 16-entry relative switch jump table for 0x5439240 (0x924450)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15), block_offsets=[357, 1500, 1130, 1332, 838, 1663, 1847, 1411, 1925, 952, 1893, 802, 890, 1798, 747, 1283])),
    (0x924490, 16, '.rodata', 'action-dispatch', 'jump_table', '0x5439240',
     'LLVM 4-entry relative switch jump table for 0x5439240 (0x924490)',
     dict(classes=(0, 1, 2, 3), block_offsets=[2288, 2567, 2482, 2496])),
    (0x9244a0, 64, '.rodata', 'action-dispatch', 'jump_table', '0x5439d70',
     'LLVM 16-entry relative switch jump table for 0x5439d70 (0x9244a0)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15), block_offsets=[357, 1500, 1130, 1332, 838, 1663, 1847, 1411, 1925, 952, 1893, 802, 890, 1798, 747, 1283])),
    (0x9244e0, 16, '.rodata', 'action-dispatch', 'jump_table', '0x5439d70',
     'LLVM 4-entry relative switch jump table for 0x5439d70 (0x9244e0)',
     dict(classes=(0, 1, 2, 3), block_offsets=[2288, 2567, 2482, 2496])),
    (0x924d30, 54, '.rodata', 'action-dispatch', 'rodata_lit', '0x5439240',
     "string literal 'deployer label must be between 2 and 4 ch...' (0x924d30)",
     dict(needle=b'deployer label must be between 2 and 4 characters long')),
    (0x924d66, 40, '.rodata', 'action-dispatch', 'rodata_lit', '0x5439240',
     "string literal 'deployer label cannot use canonical name' (0x924d66)",
     dict(needle=b'deployer label cannot use canonical name')),
    (0x924d8e, 49, '.rodata', 'action-dispatch', 'rodata_lit', '0x5439240',
     "string literal 'deployer label only accepts lower case ch...' (0x924d8e)",
     dict(needle=b'deployer label only accepts lower case characters')),
    (0x924f06, 2, '.rodata', 'abci', 'rodata_lit', '0x537f140',
     "string literal 'er' (0x924f06)",
     dict(needle=b'er')),
    (0x924f14, 12, '.rodata', 'action-dispatch', 'rodata_lit', '0x5528ee0',
     'chrono::NaiveDateTime UNIX epoch constant [0x00f6401a_u32, 0, 0] (0x924f14)',
     dict(needle=b'\x1a@\xf6\x00\x00\x00\x00\x00\x00\x00\x00\x00')),
    (0x92671c, 368, '.rodata', 'action-dispatch', 'jump_table', '0x54a2f90',
     'LLVM 92-entry relative switch jump table for 0x54a2f90 (0x92671c)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91), block_offsets=[140, 1349, 1219, 1297, 1018, 1524, 1644, 1323, 1723, 1141, 1697, 940, 1115, 1618, 810, 1245, 732, 1401, 1670, 1932, 1479, 1592, 1853, 2036, 1193, 1167, 2140, 680, 2062, 2088, 1749, 1375, 1775, 836, 706, 601, 628, 471, 2114, 1906, 1044, 1427, 1984, 367, 784, 1801, 2263, 523, 862, 992, 315, 2364, 2237, 497, 2166, 2211, 549, 1958, 888, 2010, 1070, 1501, 1566, 1271, 1096, 1543, 393, 758, 2407, 654, 263, 445, 2192, 2289, 2341, 575, 1453, 289, 2387, 237, 419, 966, 914, 185, 159, 1827, 1880, 2315, 341, 2453, 2430, 211])),
    (0x92688c, 368, '.rodata', 'action-dispatch', 'jump_table', '0x54a3a00',
     'LLVM 92-entry relative switch jump table for 0x54a3a00 (0x92688c)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91), block_offsets=[140, 1349, 1219, 1297, 1018, 1524, 1644, 1323, 1723, 1141, 1697, 940, 1115, 1618, 810, 1245, 732, 1401, 1670, 1932, 1479, 1592, 1853, 2036, 1193, 1167, 2140, 680, 2062, 2088, 1749, 1375, 1775, 836, 706, 601, 628, 471, 2114, 1906, 1044, 1427, 1984, 367, 784, 1801, 2263, 523, 862, 992, 315, 2364, 2237, 497, 2166, 2211, 549, 1958, 888, 2010, 1070, 1501, 1566, 1271, 1096, 1543, 393, 758, 2407, 654, 263, 445, 2192, 2289, 2341, 575, 1453, 289, 2387, 237, 419, 966, 914, 185, 159, 1827, 1880, 2315, 341, 2453, 2430, 211])),
    (0x926a9c, 28, '.rodata', 'action-dispatch', 'jump_table', '0x54cbc70',
     'LLVM 7-entry relative switch jump table for 0x54cbc70 (0x926a9c)',
     dict(classes=(0, 1, 2, 3, 4, 5, 1), block_offsets=[469, 277, 544, 319, 394, 301, 277])),
    (0x926ab8, 28, '.rodata', 'action-dispatch', 'jump_table', '0x54cbc70',
     'LLVM 7-entry relative switch jump table for 0x54cbc70 (0x926ab8)',
     dict(classes=(0, 1, 2, 3, 4, 5, 1), block_offsets=[1091, 891, 1156, 1026, 1221, 1283, 891])),
    (0x926ad4, 28, '.rodata', 'action-dispatch', 'jump_table', '0x54cc2e0',
     'LLVM 7-entry relative switch jump table for 0x54cc2e0 (0x926ad4)',
     dict(classes=(0, 1, 2, 3, 4, 5, 1), block_offsets=[469, 277, 544, 319, 394, 301, 277])),
    (0x926af0, 28, '.rodata', 'action-dispatch', 'jump_table', '0x54cc2e0',
     'LLVM 7-entry relative switch jump table for 0x54cc2e0 (0x926af0)',
     dict(classes=(0, 1, 2, 3, 4, 5, 1), block_offsets=[1091, 891, 1156, 1026, 1221, 1283, 891])),
    (0x926b2c, 20, '.rodata', 'action-dispatch', 'jump_table', '0x5551140',
     'LLVM 5-entry relative switch jump table for 0x5551140 (0x926b2c)',
     dict(classes=(0, 1, 2, 0, 0), block_offsets=[112, 616, 706, 112, 112])),
    (0x926b40, 20, '.rodata', 'action-dispatch', 'jump_table', '0x5551540',
     'LLVM 5-entry relative switch jump table for 0x5551540 (0x926b40)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[379, 342, 240, 515, 366])),
    (0x926b54, 20, '.rodata', 'action-dispatch', 'jump_table', '0x5551920',
     'LLVM 5-entry relative switch jump table for 0x5551920 (0x926b54)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[379, 342, 240, 515, 366])),
    (0x926ba8, 20, '.rodata', 'abci', 'jump_table', '0x5575680',
     'LLVM 5-entry relative switch jump table for 0x5575680 (0x926ba8)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[43, 1127, 852, 1051, 640])),
    (0x926bbc, 20, '.rodata', 'abci', 'jump_table', '0x5575f60',
     'LLVM 5-entry relative switch jump table for 0x5575f60 (0x926bbc)',
     dict(classes=(0, 1, 2, 3, 4), block_offsets=[43, 1127, 852, 1051, 640])),
    (0x927c78, 368, '.rodata', 'action-dispatch', 'jump_table', '0x55faa80',
     'LLVM 92-entry relative switch jump table for 0x55faa80 (0x927c78)',
     dict(classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91), block_offsets=[123, 1985, 1757, 1895, 1440, 2398, 2576, 1940, 2694, 1639, 2666, 1358, 1594, 2531, 1150, 1802, 1035, 2075, 2621, 2969, 2207, 2486, 2885, 3132, 1712, 1667, 3278, 945, 3160, 3188, 2739, 2030, 2784, 1195, 990, 810, 855, 585, 3233, 2941, 1485, 2101, 3059, 424, 1105, 2812, 3505, 658, 1240, 1412, 334, 3947, 3454, 613, 3323, 3409, 713, 3014, 1285, 3104, 1530, 2248, 2462, 1847, 1558, 2417, 469, 1077, 4037, 900, 261, 559, 3368, 3550, 3606, 758, 2179, 306, 3992, 216, 514, 1386, 1313, 178, 133, 2857, 2913, 3578, 379, 4127, 4082, 206])),
    (0x928d27, 20, '.rodata', 'action-dispatch', 'rodata_lit', '0x4fe9d90',
     'Address::ZERO [0u8; 20] constant covering 0x928d27 & 0x928d37 (0x928d27)',
     dict(needle=b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', covered_addresses=['0x928d27', '0x928d37'])),
    (0x92954d, 2, '.rodata', 'abci', 'rodata_lit', '0x54a8880',
     "string literal 'ln' (0x92954d)",
     dict(needle=b'ln')),
    (0x92954f, 1, '.rodata', 'abci', 'rodata_lit', '0x54a8880',
     "string literal 'R' (0x92954f)",
     dict(needle=b'R')),
    (0x929553, 2, '.rodata', 'abci', 'rodata_lit', '0x54a8880',
     "string literal 'no' (0x929553)",
     dict(needle=b'no')),
    (0x929555, 1, '.rodata', 'abci', 'rodata_lit', '0x54a8880',
     "string literal 'f' (0x929555)",
     dict(needle=b'f')),
    (0x929584, 5, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'locus' (0x929584)",
     dict(needle=b'locus')),
    (0x929589, 9, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'perp_dexs' (0x929589)",
     dict(needle=b'perp_dexs')),
    (0x929592, 10, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'spot_books' (0x929592)",
     dict(needle=b'spot_books')),
    (0x92959c, 13, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'agent_tracker' (0x92959c)",
     dict(needle=b'agent_tracker')),
    (0x9295a9, 24, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'funding_distribute_guard' (0x9295a9)",
     dict(needle=b'funding_distribute_guard')),
    (0x9295c1, 20, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'funding_update_guard' (0x9295c1)",
     dict(needle=b'funding_update_guard')),
    (0x9295e8, 19, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'allowed_liquidators' (0x9295e8)",
     dict(needle=b'allowed_liquidators')),
    (0x929645, 23, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'scheduled_freeze_height' (0x929645)",
     dict(needle=b'scheduled_freeze_height')),
    (0x92968f, 20, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'last_hlp_cancel_time' (0x92968f)",
     dict(needle=b'last_hlp_cancel_time')),
    (0x9296a3, 20, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'post_only_until_time' (0x9296a3)",
     dict(needle=b'post_only_until_time')),
    (0x9296b7, 22, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'post_only_until_height' (0x9296b7)",
     dict(needle=b'post_only_until_height')),
    (0x92973c, 13, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'spot_disabled' (0x92973c)",
     dict(needle=b'spot_disabled')),
    (0x929749, 15, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'prune_agent_idx' (0x929749)",
     dict(needle=b'prune_agent_idx')),
    (0x92979a, 26, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'register_token_gas_auction' (0x92979a)",
     dict(needle=b'register_token_gas_auction')),
    (0x9297b4, 23, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'perp_deploy_gas_auction' (0x9297b4)",
     dict(needle=b'perp_deploy_gas_auction')),
    (0x9297cb, 28, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'spot_pair_deploy_gas_auction' (0x9297cb)",
     dict(needle=b'spot_pair_deploy_gas_auction')),
    (0x9297f3, 23, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'begin_block_logic_guard' (0x9297f3)",
     dict(needle=b'begin_block_logic_guard')),
    (0x929840, 28, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'partial_liquidation_cooldown' (0x929840)",
     dict(needle=b'partial_liquidation_cooldown')),
    (0x92985c, 11, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'evm_enabled' (0x92985c)",
     dict(needle=b'evm_enabled')),
    (0x9298b5, 24, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'hip3_stale_mark_px_guard' (0x9298b5)",
     dict(needle=b'hip3_stale_mark_px_guard')),
    (0x9298e1, 3, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'lvt' (0x9298e1)",
     dict(needle=b'lvt')),
    (0x9298e4, 13, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'hip3_no_cross' (0x9298e4)",
     dict(needle=b'hip3_no_cross')),
    (0x9298f1, 31, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'initial_usdc_evm_system_balance' (0x9298f1)",
     dict(needle=b'initial_usdc_evm_system_balance')),
    (0x92992b, 31, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'user_to_evm_to_l1_wei_remaining' (0x92992b)",
     dict(needle=b'user_to_evm_to_l1_wei_remaining')),
    (0x92994a, 23, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'dex_abstraction_enabled' (0x92994a)",
     dict(needle=b'dex_abstraction_enabled')),
    (0x929968, 3, '.rodata', 'abci', 'rodata_lit', '0x5677fc0',
     "string literal 'pmi' (0x929968)",
     dict(needle=b'pmi')),
    (0x92996b, 3, '.rodata', 'abci', 'rodata_lit', '0x5480950',
     "string literal 'pmn' (0x92996b)",
     dict(needle=b'pmn')),
    (0x929b03, 17, '.rodata', 'abci', 'rodata_lit', '0x5485a60',
     "string literal 'linked abci state' (0x929b03)",
     dict(needle=b'linked abci state')),
    (0x92a2af, 29, '.rodata', 'action-dispatch', 'rodata_lit', '0x55cae20',
     "string literal 'cannot use USDC as base token' (0x92a2af)",
     dict(needle=b'cannot use USDC as base token')),
    (0x92a50a, 19, '.rodata', 'action-dispatch', 'rodata_lit', '0x4fe9d90',
     "string literal 'deployment disabled' (0x92a50a)",
     dict(needle=b'deployment disabled')),
    (0x92a621, 31, '.rodata', 'action-dispatch', 'rodata_lit', '0x5611a20',
     "string literal 'Staking user has no staked HYPE' covering 0x92a621 & 0x92a630 (0x92a621)",
     dict(needle=b'Staking user has no staked HYPE', covered_addresses=['0x92a621', '0x92a630'])),
    (0x937c0d, 40, '.rodata', 'action-dispatch', 'rodata_lit', '0x58c3680',
     "string literal 'Trading user is not linked to this user.' covering 0x937c0d & 0x937c1d (0x937c0d)",
     dict(needle=b'Trading user is not linked to this user.', covered_addresses=['0x937c0d', '0x937c1d'])),
    (0x93806a, 19, '.rodata', 'action-dispatch', 'rodata_lit', '0x59227c0',
     "pointer-reached serde enum name 'FSignedActionResult' (0x93806a)",
     dict(needle=b'FSignedActionResult', pointer_reached=True)),
    (0x9382b9, 3, '.rodata', 'abci', 'rodata_lit', '0x5942870',
     "string literal 'rmp' (0x9382b9)",
     dict(needle=b'rmp')),
    (0x93a5dd, 27, '.rodata', 'abci', 'rodata_lit', '0x5a04e40',
     "string literal '/tmp/evm_db_bad_abci_digest' (0x93a5dd)",
     dict(needle=b'/tmp/evm_db_bad_abci_digest')),
    (0x93a5f8, 35, '.rodata', 'abci', 'rodata_lit', '0x5a04e40',
     "string literal '/tmp/abci_state_bad_abci_digest.rmp' (0x93a5f8)",
     dict(needle=b'/tmp/abci_state_bad_abci_digest.rmp')),
    (0x93a61b, 38, '.rodata', 'abci', 'rodata_lit', '0x5a04e40',
     "string literal 'assertion failed: round > parent_round' (0x93a61b)",
     dict(needle=b'assertion failed: round > parent_round')),
    (0x93a641, 29, '.rodata', 'abci', 'rodata_lit', '0x5a04e40',
     "string literal 'assertion failed: features_ok' (0x93a641)",
     dict(needle=b'assertion failed: features_ok')),
    (0x93a65e, 41, '.rodata', 'abci', 'rodata_lit', '0x5a04e40',
     "string literal 'assertion failed: !self.state.is_frozen()' (0x93a65e)",
     dict(needle=b'assertion failed: !self.state.is_frozen()')),
    (0x93a6b9, 31, '.rodata', 'abci', 'rodata_lit', '0x5a04e40',
     "string literal 'new abci digests reached quorum' (0x93a6b9)",
     dict(needle=b'new abci digests reached quorum')),
    (0x642d708, 32, '.data.rel.ro', 'abci', 'relro_vtable', '0x22ec9b0',
     'dyn Trait 1-method vtable (drop=some, size=112, align=16) (0x642d708)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 36733216}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 74381008}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00p\x00\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', vtable_key='vt1_d1_s112_a16')),
    (0x6437600, 32, '.data.rel.ro', 'abci', 'relro_vtable', '0x26a2810',
     'dyn Trait 1-method vtable (drop=some, size=24, align=8) (0x6437600)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 40560784}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 40769920}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x18\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', vtable_key='vt1_d1_s24_a8')),
    (0x643ba60, 32, '.data.rel.ro', 'abci', 'relro_vtable', '0x2772c80',
     'dyn Trait 1-method vtable (drop=some, size=32, align=8) (0x643ba60)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 41436176}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 48457728}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00 \x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', vtable_key='vt1_d1_s32_a8')),
    (0x643ba80, 32, '.data.rel.ro', 'abci', 'relro_vtable', '0x2772c80',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x643ba80)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 47487520}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', vtable_key='vt1_d0_s8_a8')),
    (0x643df88, 40, '.data.rel.ro', 'abci', 'relro_vtable', '0x26684d0',
     'dyn Trait 2-method vtable (drop=none, size=0, align=1) (0x643df88)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 21818048}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 21818016}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', vtable_key='vt2_d0_s0_a1')),
    (0x644da30, 40, '.data.rel.ro', 'abci', 'relro_vtable', '0x2c7d5f0',
     'dyn Trait 2-method vtable (drop=none, size=8, align=8) (0x644da30)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 46665744}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 46644192}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', vtable_key='vt2_d0_s8_a8')),
    (0x64510f0, 16, '.data.rel.ro', 'abci', 'relro_str_slice', '0x2d25620',
     "&'static str fat pointer 'visor_abci_state' (len=16) (0x64510f0)",
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 4547792}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00')),
    (0x6467e58, 40, '.data.rel.ro', 'abci', 'relro_vtable', '0x36581e0',
     'dyn Trait 2-method vtable (drop=none, size=0, align=1) (0x6467e58)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 70296240}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 70296208}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', vtable_key='vt2_d0_s0_a1')),
    (0x6469148, 40, '.data.rel.ro', 'abci', 'relro_vtable', '0x3714e60',
     'dyn Trait 2-method vtable (drop=none, size=0, align=1) (0x6469148)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 66009008}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 66008976}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', vtable_key='vt2_d0_s0_a1')),
    (0x6469210, 40, '.data.rel.ro', 'abci', 'relro_vtable', '0x3714e60',
     'dyn Trait 2-method vtable (drop=none, size=0, align=1) (0x6469210)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 66009008}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 66008976}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', vtable_key='vt2_d0_s0_a1')),
    (0x6469b48, 40, '.data.rel.ro', 'abci', 'relro_vtable', '0x3714e60',
     'dyn Trait 2-method vtable (drop=none, size=0, align=1) (0x6469b48)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 73864768}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 73864736}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', vtable_key='vt2_d0_s0_a1')),
    (0x6469c88, 40, '.data.rel.ro', 'abci', 'relro_vtable', '0x3714e60',
     'dyn Trait 2-method vtable (drop=none, size=0, align=1) (0x6469c88)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 66009008}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 66008976}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', vtable_key='vt2_d0_s0_a1')),
    (0x649c4f8, 40, '.data.rel.ro', 'action-dispatch', 'relro_variant_desc', '0x4d8e0a0',
     'SerdeVariantDesc(FActionSuccess::order, idx=0) (0x649c4f8)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 9531636}, {'offset': 16, 'width': 8, 'kind': 8, 'addend': 9527853}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x0e\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x05\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', enum_name='FActionSuccess', variant_name='order', variant_index=0)),
    (0x649c520, 40, '.data.rel.ro', 'action-dispatch', 'relro_variant_desc', '0x4d8e0a0',
     'SerdeVariantDesc(FActionSuccess::cancel, idx=1) (0x649c520)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 9531636}, {'offset': 16, 'width': 8, 'kind': 8, 'addend': 9527729}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x0e\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x06\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00', enum_name='FActionSuccess', variant_name='cancel', variant_index=1)),
    (0x649c548, 40, '.data.rel.ro', 'action-dispatch', 'relro_variant_desc', '0x4d8e0a0',
     'SerdeVariantDesc(FActionSuccess::createVault, idx=2) (0x649c548)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 9531636}, {'offset': 16, 'width': 8, 'kind': 8, 'addend': 9527760}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x0e\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x0b\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00', enum_name='FActionSuccess', variant_name='createVault', variant_index=2)),
    (0x649c570, 40, '.data.rel.ro', 'action-dispatch', 'relro_variant_desc', '0x4d8e0a0',
     'SerdeVariantDesc(FActionSuccess::liquidation, idx=3) (0x649c570)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 9531636}, {'offset': 16, 'width': 8, 'kind': 8, 'addend': 9531650}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x0e\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x0b\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00', enum_name='FActionSuccess', variant_name='liquidation', variant_index=3)),
    (0x649c598, 40, '.data.rel.ro', 'action-dispatch', 'relro_variant_desc', '0x4d8e0a0',
     'SerdeVariantDesc(FActionSuccess::twapOrder, idx=4) (0x649c598)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 9531636}, {'offset': 16, 'width': 8, 'kind': 8, 'addend': 9528085}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x0e\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\t\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00', enum_name='FActionSuccess', variant_name='twapOrder', variant_index=4)),
    (0x649c5c0, 40, '.data.rel.ro', 'action-dispatch', 'relro_variant_desc', '0x4d8e0a0',
     'SerdeVariantDesc(FActionSuccess::twapCancel, idx=5) (0x649c5c0)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 9531636}, {'offset': 16, 'width': 8, 'kind': 8, 'addend': 9528075}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x0e\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\n\x00\x00\x00\x00\x00\x00\x00\x05\x00\x00\x00\x00\x00\x00\x00', enum_name='FActionSuccess', variant_name='twapCancel', variant_index=5)),
    (0x649c5e8, 40, '.data.rel.ro', 'action-dispatch', 'relro_variant_desc', '0x4d8e0a0',
     'SerdeVariantDesc(FActionSuccess::trailingStop, idx=6) (0x649c5e8)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 9531636}, {'offset': 16, 'width': 8, 'kind': 8, 'addend': 9528919}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x0e\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x0c\x00\x00\x00\x00\x00\x00\x00\x06\x00\x00\x00\x00\x00\x00\x00', enum_name='FActionSuccess', variant_name='trailingStop', variant_index=6)),
    (0x649c610, 40, '.data.rel.ro', 'action-dispatch', 'relro_variant_desc', '0x4d8e0a0',
     'SerdeVariantDesc(FActionSuccess::createSubAccount, idx=7) (0x649c610)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 9531636}, {'offset': 16, 'width': 8, 'kind': 8, 'addend': 4524384}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x0e\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00\x07\x00\x00\x00\x00\x00\x00\x00', enum_name='FActionSuccess', variant_name='createSubAccount', variant_index=7)),
    (0x649c638, 40, '.data.rel.ro', 'action-dispatch', 'relro_variant_desc', '0x4d8e0a0',
     'SerdeVariantDesc(FActionSuccess::token, idx=8) (0x649c638)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 9531636}, {'offset': 16, 'width': 8, 'kind': 8, 'addend': 9531661}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x0e\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x05\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00', enum_name='FActionSuccess', variant_name='token', variant_index=8)),
    (0x649c660, 40, '.data.rel.ro', 'action-dispatch', 'relro_variant_desc', '0x4d8e0a0',
     'SerdeVariantDesc(FActionSuccess::spot, idx=9) (0x649c660)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 9531636}, {'offset': 16, 'width': 8, 'kind': 8, 'addend': 4563088}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x0e\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\t\x00\x00\x00\x00\x00\x00\x00', enum_name='FActionSuccess', variant_name='spot', variant_index=9)),
    (0x649c688, 40, '.data.rel.ro', 'action-dispatch', 'relro_variant_desc', '0x4d8e0a0',
     'SerdeVariantDesc(FActionSuccess::validatorVote, idx=10) (0x649c688)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 9531636}, {'offset': 16, 'width': 8, 'kind': 8, 'addend': 9531666}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x0e\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\r\x00\x00\x00\x00\x00\x00\x00\n\x00\x00\x00\x00\x00\x00\x00', enum_name='FActionSuccess', variant_name='validatorVote', variant_index=10)),
    (0x649c6b0, 40, '.data.rel.ro', 'action-dispatch', 'relro_variant_desc', '0x4d8e0a0',
     'SerdeVariantDesc(FActionSuccess::governanceProposal, idx=11) (0x649c6b0)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 9531636}, {'offset': 16, 'width': 8, 'kind': 8, 'addend': 9531679}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x0e\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x12\x00\x00\x00\x00\x00\x00\x00\x0b\x00\x00\x00\x00\x00\x00\x00', enum_name='FActionSuccess', variant_name='governanceProposal', variant_index=11)),
    (0x649c6d8, 40, '.data.rel.ro', 'action-dispatch', 'relro_variant_desc', '0x4d8e0a0',
     'SerdeVariantDesc(FActionSuccess::setGlobal, idx=12) (0x649c6d8)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 9531636}, {'offset': 16, 'width': 8, 'kind': 8, 'addend': 9531697}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x0e\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\t\x00\x00\x00\x00\x00\x00\x00\x0c\x00\x00\x00\x00\x00\x00\x00', enum_name='FActionSuccess', variant_name='setGlobal', variant_index=12)),
    (0x649c700, 40, '.data.rel.ro', 'action-dispatch', 'relro_variant_desc', '0x4d8e0a0',
     'SerdeVariantDesc(FActionSuccess::delayed, idx=13) (0x649c700)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 9531636}, {'offset': 16, 'width': 8, 'kind': 8, 'addend': 9531706}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x0e\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x07\x00\x00\x00\x00\x00\x00\x00\r\x00\x00\x00\x00\x00\x00\x00', enum_name='FActionSuccess', variant_name='delayed', variant_index=13)),
    (0x649c728, 40, '.data.rel.ro', 'action-dispatch', 'relro_variant_desc', '0x4d8e0a0',
     'SerdeVariantDesc(FActionSuccess::default, idx=14) (0x649c728)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 9531636}, {'offset': 16, 'width': 8, 'kind': 8, 'addend': 9529226}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x0e\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x07\x00\x00\x00\x00\x00\x00\x00\x0e\x00\x00\x00\x00\x00\x00\x00', enum_name='FActionSuccess', variant_name='default', variant_index=14)),
    (0x64a6250, 40, '.data.rel.ro', 'abci', 'relro_vtable', '0x57c0c70',
     'dyn Trait 2-method vtable (drop=none, size=0, align=1) (0x64a6250)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 21818048}, {'offset': 32, 'width': 8, 'kind': 8, 'addend': 21818016}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', vtable_key='vt2_d0_s0_a1')),
    (0x64b6678, 40, '.data.rel.ro', 'action-dispatch', 'relro_variant_desc', '0x59227c0',
     'SerdeVariantDesc(FSignedActionResult::ok, idx=0) (0x64b6678)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 9666666}, {'offset': 16, 'width': 8, 'kind': 8, 'addend': 9666691}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x13\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', enum_name='FSignedActionResult', variant_name='ok', variant_index=0)),
    (0x64b66a0, 40, '.data.rel.ro', 'action-dispatch', 'relro_variant_desc', '0x59227c0',
     'SerdeVariantDesc(FSignedActionResult::err, idx=1) (0x64b66a0)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 9666666}, {'offset': 16, 'width': 8, 'kind': 8, 'addend': 9666693}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x13\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00', enum_name='FSignedActionResult', variant_name='err', variant_index=1)),
    (0x64bcc40, 32, '.data.rel.ro', 'abci', 'relro_vtable', '0x5b08940',
     'dyn Trait 1-method vtable (drop=some, size=32, align=8) (0x64bcc40)',
     dict(relocs=[{'offset': 0, 'width': 8, 'kind': 8, 'addend': 95588752}, {'offset': 24, 'width': 8, 'kind': 8, 'addend': 81804640}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00 \x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', vtable_key='vt1_d1_s32_a8')),
    (0x64bcc60, 32, '.data.rel.ro', 'abci', 'relro_vtable', '0x5b08940',
     'dyn Trait 1-method vtable (drop=none, size=8, align=8) (0x64bcc60)',
     dict(relocs=[{'offset': 24, 'width': 8, 'kind': 8, 'addend': 81373728}], expected_bytes=b'\x00\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', vtable_key='vt1_d0_s8_a8')),
]


POINTER_ONLY_SPECS = [
    (0x648e5d8, 16, ['abci'], 'ptr_pair_16', '0x4512d70', ['rodata', 'relro'], ['0x459280', '0x648e1f0'],
     'Rule-4 pointer-only 16-byte .data.rel.ro pair for 0x4512d70 (0x648e5d8)'),
    (0x648e5e8, 16, ['abci'], 'ptr_pair_16', '0x4512d70', ['rodata', 'relro'], ['0x459348', '0x648e1f0'],
     'Rule-4 pointer-only 16-byte .data.rel.ro pair for 0x4512d70 (0x648e5e8)'),
]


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


def compile_once(rustc: str, label: str) -> bytes:
    with tempfile.TemporaryDirectory(prefix=f"w5b_data_{label}_") as td:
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
            [rustc, *RUSTC_FLAGS, "--crate-name=data_closure_w5b", str(HERE / "src.rs"), "-o", str(src_o)],
            cwd=td_p, env=env, capture_output=True, text=True,
        )
        check(r.returncode == 0, f"rustc src.rs ({label}) failed: {r.stderr[-1000:]}")
        check(not (cargo_home / "registry").exists(), f"offline build ({label}) touched cargo registry")
        return src_o.read_bytes()


def rebuild_objects(root: Path = ROOT):
    raw, secs, rela_dyn = parse_node(root)
    rustc = find_rustc()
    ver = subprocess.check_output([rustc, "--version"], text=True).strip()
    check("1.95.0" in ver, f"expected rustc 1.95.0, got {ver}")

    # Dual clean offline builds -> prove bit-for-bit determinism (pass A == pass B).
    obj_a = compile_once(rustc, "passA")
    obj_b = compile_once(rustc, "passB")
    check(obj_a == obj_b, "non-deterministic rustc 1.95.0 build: pass A != pass B")
    obj_sha = sha256_bytes(obj_a)

    obj = ElfObj(obj_a)
    src_ro = [
        (nm, obj.sec_bytes(i), obj.relas_for(i))
        for i, nm in enumerate(obj.names)
        if nm.startswith(".rodata")
    ]
    src_relro = [
        (nm, obj.sec_bytes(i), obj.relas_for(i))
        for i, nm in enumerate(obj.names)
        if nm.startswith(".data.rel.ro")
    ]

    # Collect compiled jump-table arm equivalence classes from src.o
    compiled_jt_classes = {}
    for nm, sb, rels in src_ro:
        if len(sb) > 0 and len(sb) % 4 == 0 and len(rels) == len(sb) // 4:
            keys = [(sym, ra - ro) for ro, sym, _rt, ra in sorted(rels)]
            uniq = {}
            cls = tuple(uniq.setdefault(k, len(uniq)) for k in keys)
            compiled_jt_classes[cls] = nm

    # Index compiled .data.rel.ro sections by (len, sorted_rel_offs, raw_bytes)
    relro_index = {}
    for nm, sb, rels in src_relro:
        offs = tuple(sorted(r[0] for r in rels))
        relro_index.setdefault((len(sb), offs, sb), nm)

    # Check required vtable keys exist in compiled src.o
    vt_map = {}
    for sk, want_len, want_offs, t_sz, t_al in [
        ("vt1_d1_s112_a16", 32, (0, 24), 112, 16),
        ("vt1_d1_s24_a8",   32, (0, 24),  24,  8),
        ("vt1_d1_s32_a8",   32, (0, 24),  32,  8),
        ("vt1_d0_s8_a8",    32, (24,),     8,  8),
        ("vt2_d0_s0_a1",    40, (24, 32),  0,  1),
        ("vt2_d0_s8_a8",    40, (24, 32),  8,  8),
    ]:
        want_bytes = struct.pack("<QQQ", 0, t_sz, t_al) + b"\x00" * (want_len - 24)
        nm = relro_index.get((want_len, want_offs, want_bytes))
        check(nm is not None, f"compiled src.o missing vtable {sk} in .data.rel.ro")
        vt_map[sk] = (want_bytes, nm)

    ptr_pair_sec = relro_index.get((16, (0, 8), b"\x00" * 16))
    check(ptr_pair_sec is not None, "compiled src.o missing 16-byte pointer-pair .data.rel.ro shape")

    # Assemble data.bin, records, and shard windows
    data_bin = bytearray()
    records = []
    shard_windows = []

    for idx, (va, size, sec_nm, comp_nm, kind, ref_fn, label, extra) in enumerate(SHARD_SPECS):
        rec_id = f"node115-w5b-data-{comp_nm}-{va:x}"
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
            if "covered_addresses" in extra:
                rec_extra["covered_addresses"] = extra["covered_addresses"]
            if extra.get("pointer_reached"):
                rec_extra["pointer_reached"] = True
        elif kind == "jump_table":
            cls = extra["classes"]
            check(cls in compiled_jt_classes, f"compiled src.o missing jump table class {len(cls)}/{len(set(cls))} for {va:#x}")
            fn_va = int(ref_fn, 0)
            bos = extra["block_offsets"]
            check(len(bos) * 4 == size, f"jt size mismatch for {va:#x}")
            comp = b"".join(struct.pack("<i", fn_va + bo - va) for bo in bos)
            compiled_sec = compiled_jt_classes[cls]
            rec_extra["jump_table_classes"] = list(cls)
            rec_extra["jump_table_block_offsets"] = bos
        elif kind == "relro_variant_desc":
            eb = extra["expected_bytes"]
            nm = relro_index.get((40, (0, 16), eb))
            check(nm is not None, f"compiled src.o missing SerdeVariantDesc for {va:#x}")
            comp = eb
            compiled_sec = nm
            relocs = extra["relocs"]
        elif kind == "relro_str_slice":
            eb = extra["expected_bytes"]
            nm = relro_index.get((16, (0,), eb))
            check(nm is not None, f"compiled src.o missing &'static str fat pointer for {va:#x}")
            comp = eb
            compiled_sec = nm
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
            "source_file": "src.rs",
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

    # Audit the 2 Rule-4 pointer-only .data.rel.ro objects (excluded from shard)
    pointer_only_records = []
    for va, size, comps, shape_kind, ref_fn, target_kinds, targets_hex, label in POINTER_ONLY_SPECS:
        targets = [int(x, 0) for x in targets_hex]
        sec = secs[".data.rel.ro"]
        off = sec["offset"] + (va - sec["address"])
        tgt = raw[off : off + size]
        check(len(targets) * 8 == size, f"pointer-only target count mismatch at {va:#x}")
        check(tgt == b"\x00" * size, f"pointer-only .data.rel.ro {va:#x} not zero-filled")
        relocs = []
        for slot_idx, tva in enumerate(targets):
            ro_s = slot_idx * 8
            check(
                rela_dyn.get(va + ro_s) == (R_X86_64_RELATIVE, tva),
                f"pointer-only .rela.dyn mismatch at {va + ro_s:#x}",
            )
            relocs.append({"offset": ro_s, "width": 8, "kind": R_X86_64_RELATIVE, "addend": tva})
        pointer_only_records.append({
            "id": f"node115-w5b-ptronly-{va:x}",
            "components": comps,
            "section": ".data.rel.ro",
            "address": va,
            "end": va + size,
            "size": size,
            "shape_kind": shape_kind,
            "target_kinds": target_kinds,
            "label": label,
            "referencing_function": ref_fn,
            "source_file": "src.rs",
            "compiled_section": ptr_pair_sec,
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

    records_doc = {
        "schema_version": 1,
        "target": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "components": ["action-dispatch", "abci"],
        "rustc": ver,
        "rustc_flags": RUSTC_FLAGS,
        "dual_clean_build_obj_sha256": obj_sha,
        "total_objects": len(records),
        "total_bytes": len(data_bin),
        "total_direct_refs": sum(v["direct_refs"] for v in per_component.values()),
        "total_pointer_reached": sum(v["pointer_reached"] for v in per_component.values()),
        "shard_reloc_slots": sum(len(r["relocations"] or []) for r in records),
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
    offline_log = (
        f"rustc_version: {ver}\n"
        f"rustc_flags: {' '.join(RUSTC_FLAGS)}\n"
        f"source: research/work-items/RE-002-i11363-data-closure-w5b-115/src.rs\n"
        f"pass_a_obj_sha256: {obj_sha}\n"
        f"pass_b_obj_sha256: {obj_sha}\n"
        f"dual_build_equal: true\n"
        f"cargo_registry_touched: false\n"
        f"captured_binaries_executed: false\n"
        f"shard_objects: {len(records)}\n"
        f"shard_bytes: {len(data_bin)}\n"
        f"covered_direct_refs: {records_doc['total_direct_refs']}\n"
        f"pointer_reached_objects: {records_doc['total_pointer_reached']}\n"
        f"shard_reloc_slots: {records_doc['shard_reloc_slots']}\n"
        f"pointer_only_objects: {len(pointer_only_records)}\n"
        f"pointer_only_bytes: {records_doc['pointer_only_bytes']}\n"
        f"pointer_only_reloc_slots: {records_doc['pointer_only_reloc_slots']}\n"
    )
    return bytes(data_bin), records_doc, shard_doc, offline_log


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

    # Combined data spans (existing + this shard's .rodata) for validating pointer targets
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
            # Flip a guaranteed non-relocation byte (+8 for .data.rel.ro, -1 for .rodata)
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
            check(len(relocs) > 0, f"missing relocations for .data.rel.ro {va:#x}")
            if not (inject_ptronly_in_shard and idx == len(recs) - 1):
                check(
                    w["relocations"] == {"path": RECORDS_REL, "pointer": ["records", idx, "relocations"]},
                    f"bad shard relocations pointer at {idx}",
                )
            mask = set()
            for r in relocs:
                ro_s, rw, rk, ra = r["offset"], r["width"], r["kind"], r["addend"]
                check(
                    rw == 8 and rk == R_X86_64_RELATIVE and ro_s % 8 == 0 and 0 <= ro_s and ro_s + 8 <= sz,
                    f"bad reloc {va:#x}+{ro_s}",
                )
                check(bytes(src[ro_s : ro_s + 8]) == b"\x00" * 8, f"non-zero slot in source {va:#x}+{ro_s}")
                check(bytes(tgt[ro_s : ro_s + 8]) == b"\x00" * 8, f"non-zero slot in target {va:#x}+{ro_s}")
                check(rela_dyn.get(va + ro_s) == (R_X86_64_RELATIVE, ra), f".rela.dyn mismatch at {va + ro_s:#x}")
                if text_s["address"] <= ra < text_s["address"] + text_s["size"]:
                    check(ra in code_starts, f".text vtable target {ra:#x} at {va:#x} not registered")
                else:
                    check(span_contains(all_data_spans, ra), f"data target {ra:#x} at {va:#x} not covered")
                mask.update(range(ro_s, ro_s + 8))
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

    # Audit Rule-4 pointer-only .data.rel.ro objects (excluded from shard)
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
            check(
                span_contains(all_data_spans, r["addend"]),
                f"pointer-only target {r['addend']:#x} at {va:#x} not registered in data-windows",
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
    existing_va = ctx["other_spans"][0][0]

    controls = [
        ("flip_rodata_literal", dict(flip_idx=str_i)),
        ("flip_rodata_jump_table", dict(flip_idx=jt_i)),
        ("flip_relro_non_reloc_byte", dict(flip_idx=rel_i)),
        ("bad_rela_dyn_addend", dict(bad_addend_idx=rel_i)),
        ("drop_relro_reloc", dict(drop_reloc_idx=rel_i)),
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
            f"{len(records_doc['pointer_only_records'])} pointer-only shapes bit-for-bit "
            f"(obj sha256={records_doc['dual_clean_build_obj_sha256'][:16]}...)"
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
