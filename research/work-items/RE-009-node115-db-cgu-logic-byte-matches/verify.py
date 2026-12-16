#!/usr/bin/env python3
"""Verify 4 strictly disjoint first-party ThinLTO + tikv-jemallocator storage (db CGU + db_home) business-logic FDEs (2,218 B)."""

from __future__ import annotations

import argparse
import copy
import glob
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
RECORDS_PATH = HERE / "records.json"
BODIES_PATH = HERE / "bodies.bin"
FDE_TSV_PATH = REPO / "work" / "index" / "node-115-fde.tsv"
BYTE_WINDOWS_PATH = REPO / "research" / "byte-windows.json"

EXPECTED_BINARY_PATH = "artifacts/node/115/hl-node"
EXPECTED_BINARY_SIZE = 105896032
EXPECTED_BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WINDOW_SPECS = [
    ("storage", "db_hub_checkpoint_evm_1692ff0", "db/src/db_hub.rs DbHub::checkpoint_evm", 0x1692FF0, 0x1693220),
    ("storage", "db_block_reader_error_display_16940b0", "db/src/block_reader.rs <BlockReaderError as Display>::fmt", 0x16940B0, 0x16941D9),
    ("storage", "db_home_check_evm_bundle_guard_44699c0", "db/src/db_home.rs check_db_home_evm", 0x44699C0, 0x4469BD8),
    ("storage", "db_home_check_core_bundle_guard_5a007c0", "db/src/db_home.rs check_db_home_core", 0x5A007C0, 0x5A00AF9),
]

RODATA_ANCHORS = [
    ("rocksdb_prop_cur_size_mem_tables", 0x47B310, "rocksdb.cur-size-all-mem-tables"),
    ("rocksdb_prop_block_cache_usage", 0x47B32F, "rocksdb.block-cache-usage"),
    ("rocksdb_prop_size_all_mem_tables", 0x47B348, "rocksdb.size-all-mem-tables"),
    ("block_reader_invalid_height", 0x44112D, "invalid block height: "),
    ("block_reader_deserialize_err", 0x43EF2D, "could not deserialize db value"),
    ("block_reader_tokio_join", 0x43180A, "Tokio spawn_blocking join: "),
    ("block_reader_rocksdb_err", 0x447E16, "rocks db error: "),
    ("block_reader_more_than", 0x44E539, "More than "),
    ("db_home_contains_db_bundle", 0x44DBF6, "db_home contains db_bundle "),
    ("db_hub_default_subdir", 0x443E3B, "/hyperliquid_data/db_hub"),
    ("shard_evm_state", 0x459A58, "EvmState"),
    ("shard_exchange", 0x4595C0, "Exchange"),
    ("shard_rpc", 0x47B428, "Rpc"),
]

BASE_RS = r"""#![forbid(unsafe_code)]
use core::fmt;
use std::sync::LazyLock;

#[repr(C)]
pub struct GlobalHome {
    pub prefix: [u8; 0x18],
    pub home: String,
    pub tail: [u8; 0x20],
}

pub static GLOBAL_HOME: LazyLock<GlobalHome> = LazyLock::new(|| {
    if std::hint::black_box(false) {
        panic!("init");
    }
    GlobalHome {
        prefix: [0; 0x18],
        home: std::env::var("HOME").unwrap_or_default(),
        tail: [0; 0x20],
    }
});

pub enum DbHomeExt {
    Default,
    Custom(String),
}

impl fmt::Display for DbHomeExt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Default => write!(f, "{}/hyperliquid_data/db_hub", GLOBAL_HOME.home),
            Self::Custom(s) => write!(f, "{s}"),
        }
    }
}

#[inline(never)]
pub fn path_exists(p: &str) -> bool {
    if std::hint::black_box(false) {
        panic!("exists");
    }
    std::hint::black_box(p);
    std::hint::black_box(false)
}
"""

LIB_RS = r"""#![forbid(unsafe_code)]
use core::fmt;
use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::LazyLock;

static LOG_DIR: LazyLock<String> = LazyLock::new(|| {
    if black_box(false) {
        panic!("log");
    }
    String::from("x")
});

#[derive(Clone, Copy, Debug)]
pub enum RocksDbShard {
    Exchange,
    Rpc,
    EvmState,
}

impl fmt::Display for RocksDbShard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Exchange => "Exchange",
            Self::Rpc => "Rpc",
            Self::EvmState => "EvmState",
        };
        f.pad(s)
    }
}

#[derive(Debug)]
pub struct OwnedDbDir(pub String);
impl fmt::Display for OwnedDbDir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", &self.0)
    }
}

pub struct DbHub {
    pub home: OwnedDbDir,
    pub dbs: BTreeMap<u8, u64>,
}

#[inline(never)]
fn checkpoint_dir(home: &OwnedDbDir, height: u64) -> String {
    if black_box(false) {
        panic!("dir");
    }
    black_box((home, height));
    String::from("dir")
}

#[inline(never)]
fn marker_path(shard: RocksDbShard, dir: &str) -> String {
    if black_box(false) {
        panic!("mk");
    }
    black_box((shard as u8, dir));
    String::from("mk")
}

#[inline(never)]
fn collect_stats<I: Iterator<Item = (u8, usize)>>(it: I) -> Vec<u64> {
    if black_box(false) {
        panic!("st");
    }
    black_box(it);
    Vec::new()
}

#[inline(never)]
fn log_stats(v: Vec<u64>) {
    if black_box(false) {
        panic!("lg");
    }
    black_box(v);
}

#[inline(never)]
fn copy_checkpoint(hub: &DbHub, dir: &str, shard: RocksDbShard) {
    if black_box(false) {
        panic!("cp");
    }
    black_box((hub, dir, shard as u8));
}

#[inline(never)]
pub fn checkpoint_evm(hub: &DbHub, height: u64) -> (String, bool) {
    let dir = checkpoint_dir(&hub.home, height);
    let exists = base_crate::path_exists(&marker_path(RocksDbShard::EvmState, &dir));
    if !exists {
        let _ = &*LOG_DIR;
        let props = [
            "rocksdb.cur-size-all-mem-tables",
            "rocksdb.block-cache-usage",
            "rocksdb.size-all-mem-tables",
        ];
        let stats = collect_stats(hub.dbs.iter().map(|(&k, _)| (k, props[0].len())));
        log_stats(stats);
        let dir2 = checkpoint_dir(&hub.home, height);
        copy_checkpoint(hub, &dir2, RocksDbShard::EvmState);
    }
    let created = !exists;
    (dir, created)
}

#[inline(never)]
pub fn keep_alive(hub: &DbHub) {
    let _ = black_box(marker_path(RocksDbShard::Rpc, "z"));
    copy_checkpoint(hub, "z", RocksDbShard::Exchange);
}

pub enum BlockReaderError {
    InvalidBlockHeight(u64),
    Deserialize(String),
    TokioJoin(String),
    RocksDb(String),
    TooManyArchived(u64),
}

impl fmt::Display for BlockReaderError {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBlockHeight(h) => write!(f, "invalid block height: {h}"),
            Self::Deserialize(e) => write!(f, "could not deserialize db value: {e}"),
            Self::TokioJoin(e) => write!(f, "Tokio spawn_blocking join: {e}"),
            Self::RocksDb(e) => write!(f, "rocks db error: {e}"),
            Self::TooManyArchived(n) => write!(f, "More than {n} archived blocks requested"),
        }
    }
}
"""

MAIN_RS = r"""#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use base_crate::DbHomeExt;
use db_cgu_logic::*;
use std::collections::BTreeMap;
use std::hint::black_box;

#[inline(never)]
fn check_contains_db_bundle(shard: &str, dir: &str) -> bool {
    if black_box(false) {
        panic!("unwind");
    }
    black_box((shard, dir));
    black_box(false)
}

#[inline(never)]
pub fn check_db_home_evm(db_home: &OwnedDbDir) {
    let dir = db_home.to_string();
    for shard in [RocksDbShard::EvmState] {
        if check_contains_db_bundle(&shard.to_string(), &dir) {
            panic!("db_home contains db_bundle {shard:?}");
        }
    }
}

#[inline(never)]
pub fn check_db_home_core(db_home: &DbHomeExt) {
    let dir = db_home.to_string();
    for shard in [RocksDbShard::Exchange, RocksDbShard::Rpc] {
        if check_contains_db_bundle(&shard.to_string(), &dir) {
            panic!("db_home contains db_bundle {shard:?}");
        }
    }
}

fn main() {
    let hub = black_box(DbHub {
        home: OwnedDbDir(String::from("h")),
        dbs: BTreeMap::new(),
    });
    let _ = black_box(checkpoint_evm(&hub, black_box(10)));
    keep_alive(&hub);

    for e in [
        BlockReaderError::InvalidBlockHeight(1),
        BlockReaderError::Deserialize(String::from("a")),
        BlockReaderError::TokioJoin(String::from("b")),
        BlockReaderError::RocksDb(String::from("c")),
        BlockReaderError::TooManyArchived(2),
    ] {
        let _ = black_box(format!("{e}"));
    }

    let d = black_box(OwnedDbDir(String::from("x")));
    check_db_home_evm(&d);
    let h1 = black_box(DbHomeExt::Custom(String::from("x")));
    let h2 = black_box(DbHomeExt::Default);
    check_db_home_core(&h1);
    check_db_home_core(&h2);
}
"""


def _exact_int(value, label, maximum=(1 << 64) - 1, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("%s must be an exact integer in range" % label)
    return value


def _exact_data(data):
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    return data


def _exact_str(value, label):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % label)
    return value


def _exact_bytes(value, label):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % label)
    return value


def _exact_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % label)
    return value


def _exact_float(value, label):
    if type(value) is not float:
        raise ValueError("%s must be an exact float" % label)
    return value


def _exact_list(value, label):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % label)
    return value


def _exact_tuple(value, label, length=None):
    if type(value) is not tuple or (length is not None and len(value) != length):
        raise ValueError("%s must be an exact tuple" % label)
    return value


def _exact_dict(value, label):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % label)
    return value


def _exact_set(value, label):
    if type(value) is not set:
        raise ValueError("%s must be an exact set" % label)
    return value


def _exact_hex_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, expect in table.items():
        _exact_int(va, label + " address")
        if type(expect) is not str or not expect or len(expect) % 2:
            raise ValueError("%s values must be exact hex text" % label)
        bytes.fromhex(expect)
    return table


def _exact_int_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, target in table.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target")
    return table


def _exact_calls(calls, label="calls"):
    _exact_tuple(calls, label)
    if not calls:
        raise ValueError("%s must be nonempty" % label)
    for call in calls:
        _exact_tuple(call, label + " entry", 2)
        _exact_int(call[0], label + " address")
        _exact_int(call[1], label + " target")
    return calls


def _exact_references(references):
    _exact_tuple(references, "references")
    if not references:
        raise ValueError("references must be nonempty")
    for reference in references:
        _exact_tuple(reference, "reference", 4)
        va, prefix, length, target = reference
        _exact_int(va, "reference address")
        if type(prefix) is not bytes or not prefix:
            raise ValueError("reference prefix must be exact nonempty bytes")
        _exact_int(length, "reference length", 64)
        if length <= len(prefix):
            raise ValueError("reference length must exceed its prefix")
        _exact_int(target, "reference target")
    return references


def _exact_spans(spans, label="spans"):
    _exact_tuple(spans, label)
    if not spans:
        raise ValueError("%s must be nonempty" % label)
    for span in spans:
        _exact_tuple(span, label + " entry", 2)
        _exact_int(span[0], label + " start")
        _exact_int(span[1], label + " end")
        if span[1] <= span[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return spans


def _exact_fdes(fdes):
    _exact_list(fdes, "fdes")
    if not fdes:
        raise ValueError("fdes must be nonempty")
    starts = set()
    for fde in fdes:
        _exact_dict(fde, "fde")
        start = _exact_int(fde.get("start"), "fde start")
        end = _exact_int(fde.get("end"), "fde end")
        if end <= start or start in starts:
            raise ValueError("fde extents must be nonempty and unique")
        starts.add(start)
    return fdes


def _exact_result(value, label="result"):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact text" % label)
            _exact_result(item, label)
    elif type(value) is list:
        for item in value:
            _exact_result(item, label)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise ValueError("%s values must be exact JSON values" % label)
    return value


def _exact_path(value, label):
    from pathlib import Path as _Path
    if type(value) not in (_Path, type(_Path())):
        raise ValueError("%s must be an exact Path" % label)
    return value


def _exact_path_or_text(value, label):
    if type(value) is str:
        return value
    return _exact_path(value, label)


def _exact_argv(argv):
    if argv is not None and (type(argv) is not list or any(
            type(arg) is not str for arg in argv)):
        raise ValueError("argv must be an exact list of exact text")
    return argv


def _exact_rel(rel, label="relocations"):
    _exact_dict(rel, label)
    for va, target in rel.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target", (1 << 64) - 1, -(1 << 63))
    return rel



def _exact_value(value, label):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_value(key, label)
            _exact_value(item, label)
    elif type(value) in (list, tuple, set, frozenset):
        for item in value:
            _exact_value(item, label)
    elif type(value) not in (str, bytes, int, float, bool, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_data_mutable(data):
    if type(data) not in (bytes, bytearray):
        raise ValueError("data must be exact bytes or bytearray")
    return data


def _exact_sections(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_rows(rows, label="rows"):
    _exact_dict(rows, label)
    for va, row in rows.items():
        _exact_int(va, label + " address")
        _exact_tuple(row, label + " entry", 2)
        if type(row[0]) is not str or not row[0] or len(row[0]) % 2:
            raise ValueError("%s bytes must be exact hex text" % label)
        bytes.fromhex(row[0])
        _exact_str(row[1], label + " text")
    return rows


def _exact_range(entry, label):
    _exact_tuple(entry, label, 2)
    _exact_int(entry[0], label + " start")
    _exact_int(entry[1], label + " end")
    if entry[1] <= entry[0]:
        raise ValueError("%s end must exceed start" % label)
    return entry

def _exact_pinned(value, label, allow_bool=False, allow_float=False):
    if type(value) is dict:
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple, float, bool):
                raise ValueError("%s keys must be exact" % label)
            _exact_pinned(key, label, allow_bool, allow_float)
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) in (list, tuple, set, frozenset):
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for item in value:
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) is bool:
        if not allow_bool:
            raise ValueError("%s values must not be bool" % label)
    elif type(value) is float:
        if not allow_float:
            raise ValueError("%s values must not be float" % label)
    elif type(value) is int:
        if not -(1 << 512) <= value <= (1 << 512):
            raise ValueError("%s values must be in range" % label)
    elif type(value) not in (str, bytes, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_hex_text(value, label):
    _exact_str(value, label)
    if not value or len(value) % 2:
        raise ValueError("%s must be exact hex text" % label)
    bytes.fromhex(value)
    return value




def _exact_callable(value, label):
    if not callable(value):
        raise ValueError("%s must be callable" % label)
    return value


def _exact_out_int(value, label):
    _exact_list(value, label)
    if len(value) != 1:
        raise ValueError("%s must hold one value" % label)
    _exact_int(value[0], label + " value")
    return value


def _exact_out_result(value):
    _exact_list(value, "result")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not bytes):
        raise ValueError("result must hold exact bytes or None")
    return value


def _exact_out_fragment(value):
    if value is None:
        return value
    _exact_list(value, "fragment checksum")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not int):
        raise ValueError("fragment checksum must hold an exact integer or None")
    return value


def _exact_param(param):
    _exact_dict(param, "param")
    _exact_value(param, "param")
    return param


def _exact_case(case):
    _exact_dict(case, "case")
    for field in ("group", "scenario", "param", "expected"):
        _exact_str(case.get(field), "case " + field)
    if "id" in case:
        _exact_str(case["id"], "case id")
    return case


def _exact_script(script, label="script"):
    _exact_list(script, label)
    for entry in script:
        _exact_dict(entry, label + " entry")
        _exact_value(entry, label + " entry")
    return script


def _exact_secs(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        for field in ("type", "address", "offset", "size"):
            _exact_int(sec.get(field), "section " + field)
        if "name" in sec:
            _exact_str(sec["name"], "section name")
        if "flags" in sec:
            _exact_int(sec["flags"], "section flags")
    return secs


def _exact_extents(extents, label="extents"):
    if type(extents) not in (list, set, tuple) or not extents:
        raise ValueError("%s must be an exact nonempty container" % label)
    for extent in extents:
        _exact_tuple(extent, label + " entry", 2)
        _exact_int(extent[0], label + " start")
        _exact_int(extent[1], label + " end")
        if extent[1] <= extent[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return extents


def _exact_roles(roles):
    _exact_list(roles, "roles")
    if not roles or any(type(role) is not str for role in roles):
        raise ValueError("roles must be exact text")
    return roles



def _exact_by_offset(by_offset):
    _exact_dict(by_offset, "relocations")
    for va, entry in by_offset.items():
        _exact_int(va, "relocation address")
        _exact_tuple(entry, "relocation entry", 2)
        _exact_str(entry[0], "relocation kind")
        if type(entry[1]) is int:
            _exact_int(entry[1], "relocation target", 1 << 64, -(1 << 63))
        else:
            _exact_str(entry[1], "relocation target")
    return by_offset


def _exact_targets(targets):
    if type(targets) not in (list, tuple, set) or not targets:
        raise ValueError("targets must be an exact nonempty container")
    for target in targets:
        _exact_int(target, "target")
    return targets


def _exact_handle(handle):
    _exact_dict(handle, "handle")
    if set(handle) != {"root", "height", "size"}:
        raise ValueError("handle keys must be exact")
    for field in ("root", "height", "size"):
        _exact_int(handle[field], "handle " + field)
    return handle


def _exact_pin_table(table, hex_text=False):
    _exact_dict(table, "pin table")
    for label, entry in table.items():
        _exact_str(label, "pin label")
        _exact_tuple(entry, "pin entry", 2)
        _exact_int(entry[0], "pin site")
        if hex_text:
            _exact_hex_text(entry[1], "pin bytes")
        elif type(entry[1]) is not bytes or not entry[1]:
            raise ValueError("pin bytes must be exact nonempty bytes")
    return table


def _exact_secs_map(secs):
    _exact_dict(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for name, sec in secs.items():
        _exact_str(name, "section name")
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_starts(starts, by_start):
    _exact_list(starts, "starts")
    if not starts:
        raise ValueError("starts must be nonempty")
    for start in starts:
        _exact_int(start, "start")
    _exact_dict(by_start, "bodies")
    for start, body in by_start.items():
        _exact_int(start, "body start")
        _exact_dict(body, "body")
        _exact_int(body.get("start"), "body start")
        _exact_int(body.get("end"), "body end")
        if body["end"] <= body["start"]:
            raise ValueError("body extents must be nonempty")
    return starts



def _exact_image_data(value, label="data"):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)


def _exact_spec(spec):
    _exact_dict(spec, "spec")
    for key in spec:
        _exact_str(key, "spec key")
    _exact_value(spec, "spec")
    return spec


def _exact_image(image):
    if type(image) in (str, bytes, bytearray, int, float, bool, list, tuple,
                       dict, set, frozenset, type(None)):
        raise ValueError("image must be an exact image object")
    if not (callable(getattr(image, "read", None)) or
            callable(getattr(image, "offset", None))):
        raise ValueError("image must be an exact image object")
    return image


def _exact_secs(secs):
    _exact_list(secs, "sections")
    for sec in secs:
        _exact_dict(sec, "section")
        for key, value in sec.items():
            _exact_str(key, "section key")
            if key == "name":
                _exact_str(value, "section name")
            else:
                _exact_int(value, "section " + key, 1 << 64, -(1 << 63))
    return secs


def _exact_fde(fde):
    _exact_dict(fde, "fde")
    for key, value in fde.items():
        _exact_str(key, "fde key")
        if value is not None:
            _exact_int(value, "fde " + key)
    return fde


def _exact_condition(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    return condition


def _exact_secs_any(secs, label="sections"):
    if type(secs) is dict:
        rows = list(secs.values())
        for key in secs:
            _exact_str(key, label + " key")
    elif type(secs) is list:
        rows = secs
    else:
        raise ValueError("%s must be an exact list or dict" % label)
    if not rows:
        raise ValueError("%s must be nonempty" % label)
    for sec in rows:
        _exact_dict(sec, label + " entry")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec.get(field), label + " " + field)
        _exact_str(sec.get("name"), label + " name")
    return secs


def _exact_segs(segs):
    _exact_list(segs, "segments")
    if not segs:
        raise ValueError("segments must be nonempty")
    for seg in segs:
        _exact_tuple(seg, "segment", 3)
        for value in seg:
            _exact_int(value, "segment field")
    return segs


def _exact_obj(value, label):
    if type(value) in (str, bytes, bytearray, int, float, bool, list,
                       tuple, dict, set, frozenset, type(None)):
        raise ValueError("%s must be an exact object" % label)
    return value


def _exact_schedule(schedule):
    if schedule is None:
        return schedule
    if type(schedule) not in (list, tuple):
        raise ValueError("schedule must be an exact list or tuple")
    for entry in schedule:
        if entry is not None:
            _exact_int(entry, "schedule entry")
    return schedule


def _exact_feat(feat):
    _exact_dict(feat, "features")
    for key, value in feat.items():
        _exact_str(key, "feature name")
        _exact_bool(value, "feature " + key)
    return feat


def _exact_params(parameters):
    _exact_dict(parameters, "parameters")
    if not parameters:
        raise ValueError("parameters must be nonempty")
    for key, value in parameters.items():
        _exact_str(key, "parameter name")
        _exact_int(value, "parameter " + key, 1 << 128, -(1 << 128))
    return parameters


def _exact_int_dict(value, label):
    _exact_dict(value, label)
    for key, item in value.items():
        _exact_int(key, label + " key", 1 << 128, -(1 << 128))
        _exact_int(item, label + " value", 1 << 128, -(1 << 128))
    return value



def _exact_tables():
    _exact_str(BASE_RS, "base rs")
    _exact_path(BODIES_PATH, "bodies path")
    _exact_path(BYTE_WINDOWS_PATH, "byte windows path")
    _exact_str(EXPECTED_BINARY_PATH, "expected binary path")
    _exact_str(EXPECTED_BINARY_SHA256, "expected binary sha256")
    _exact_int(EXPECTED_BINARY_SIZE, "expected binary size", 1 << 512, -(1 << 512))
    _exact_path(FDE_TSV_PATH, "fde tsv path")
    _exact_path(HERE, "here")
    _exact_str(LIB_RS, "lib rs")
    _exact_str(MAIN_RS, "main rs")
    _exact_path(RECORDS_PATH, "records path")
    _exact_path(REPO, "repo")
    _exact_list(RODATA_ANCHORS, "rodata anchors")
    _exact_pinned(RODATA_ANCHORS, "rodata anchors")
    _exact_list(WINDOW_SPECS, "window specs")
    _exact_pinned(WINDOW_SPECS, "window specs")

def parse_elf_sections(data: bytes) -> dict[str, tuple[int, int, int]]:
    _exact_image_data(data, "data")
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    sections: dict[str, tuple[int, int, int]] = {}
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _sh_type, _sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
            "<IIQQQQ", data, off
        )
        end = data.index(b"\x00", shstr_off + sh_name)
        sections[data[shstr_off + sh_name : end].decode("ascii")] = (sh_addr, sh_offset, sh_size)
    return sections


def parse_obj_sections(obj: bytes) -> dict[str, tuple[bytes, list[int]]]:
    _exact_image_data(obj, "obj")
    if len(obj) < 64 or obj[:4] != b"\x7fELF":
        return {}
    o_shoff = struct.unpack_from("<Q", obj, 0x28)[0]
    o_shentsize, o_shnum, o_shstrndx = struct.unpack_from("<HHH", obj, 0x3A)
    o_shstr = struct.unpack_from("<Q", obj, o_shoff + o_shstrndx * o_shentsize + 24)[0]
    o_secs = []
    for i in range(o_shnum):
        off = o_shoff + i * o_shentsize
        sh_name, sh_type, _sh_flags, _sh_addr, sh_offset, sh_size, _sh_link, sh_info = (
            struct.unpack_from("<IIQQQQII", obj, off)
        )
        end = obj.index(b"\x00", o_shstr + sh_name)
        o_secs.append(
            (i, obj[o_shstr + sh_name : end].decode("utf-8", "replace"), sh_type, sh_offset, sh_size, sh_info)
        )

    relocs: dict[int, list[int]] = {}
    for _idx, _name, stype, soff, ssz, sinfo in o_secs:
        if stype == 4:
            offs: set[int] = set()
            for p in range(soff, soff + ssz, 24):
                r_offset, r_info, _r_addend = struct.unpack_from("<QQq", obj, p)
                width = 8 if (r_info & 0xFFFFFFFF) == 1 else 4
                for k in range(width):
                    offs.add(r_offset + k)
            relocs[sinfo] = sorted(offs)

    by_name: dict[str, tuple[bytes, list[int]]] = {}
    for idx, name, stype, soff, ssz, _sinfo in o_secs:
        if stype == 1 and name.startswith(".text."):
            by_name[name] = (obj[soff : soff + ssz], relocs.get(idx, []))
    return by_name


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    with FDE_TSV_PATH.open("r", encoding="utf-8") as fh:
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2 and parts[0].startswith("0x"):
                fdes[int(parts[0], 16)] = int(parts[1], 16)
    return fdes


def compile_thinlto_jemalloc(target_dir: Path | None = None) -> tuple[list[tuple[str, bytes, list[int]]], str]:
    if target_dir is not None:
        _exact_path(target_dir, "target_dir")
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    with tempfile.TemporaryDirectory(prefix="node115-db-cgu-logic-") as td:
        root = Path(td)
        (root / "base_crate" / "src").mkdir(parents=True)
        (root / "db_cgu_logic" / "src").mkdir(parents=True)
        (root / "app" / "src").mkdir(parents=True)
        (root / "Cargo.toml").write_text(
            '[workspace]\nmembers = ["base_crate", "db_cgu_logic", "app"]\nresolver = "2"\n\n'
            '[profile.release]\nopt-level = 3\nlto = "thin"\noverflow-checks = true\n',
            encoding="utf-8",
        )
        (root / "base_crate" / "Cargo.toml").write_text(
            '[package]\nname = "base_crate"\nversion = "0.1.0"\nedition = "2021"\n',
            encoding="utf-8",
        )
        (root / "db_cgu_logic" / "Cargo.toml").write_text(
            '[package]\nname = "db_cgu_logic"\nversion = "0.1.0"\nedition = "2021"\n\n'
            '[dependencies]\nbase_crate = { path = "../base_crate" }\n',
            encoding="utf-8",
        )
        (root / "app" / "Cargo.toml").write_text(
            '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n'
            '[dependencies]\nbase_crate = { path = "../base_crate" }\n'
            'db_cgu_logic = { path = "../db_cgu_logic" }\n'
            'tikv-jemallocator = "=0.6.0"\n',
            encoding="utf-8",
        )
        (root / "base_crate" / "src" / "lib.rs").write_text(BASE_RS, encoding="utf-8")
        (root / "db_cgu_logic" / "src" / "lib.rs").write_text(LIB_RS, encoding="utf-8")
        (root / "app" / "src" / "main.rs").write_text(MAIN_RS, encoding="utf-8")

        tdir = target_dir if target_dir is not None else (root / "target")
        deps = tdir / "release" / "deps"
        if deps.exists():
            for old_o in list(deps.glob("app-*.o")) + list(deps.glob("db_cgu_logic-*.o")):
                old_o.unlink()

        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = str(tdir)
        env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "4")
        env["RUSTFLAGS"] = "-C save-temps"
        subprocess.run(
            ["cargo", "+1.95.0", "build", "--offline", "--release", "--manifest-path", str(root / "Cargo.toml")],
            env=env,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        compiled: list[tuple[str, bytes, list[int]]] = []
        for obj_path in sorted(deps.glob("app-*.o")) + sorted(deps.glob("db_cgu_logic-*.o")):
            for sym, (cbytes, roffs) in parse_obj_sections(obj_path.read_bytes()).items():
                compiled.append((sym, cbytes, roffs))
        if not compiled:
            raise AssertionError("ThinLTO + jemalloc build produced no ELF .text.* objects")
        return compiled, ver


def extract_interval(w: dict, fdes: dict[int, int]) -> tuple[int, int] | None:
    _exact_dict(w, "w")
    _exact_dict(fdes, "fdes")
    s = None
    for k in ("start", "start_va", "va_start", "fde_start", "node115_start", "va", "start_addr"):
        if w.get(k) is not None:
            s = w[k]
            break
    if s is None:
        return None
    si = int(s, 16) if isinstance(s, str) else int(s)
    for k in ("end", "end_va", "va_end", "fde_end", "node115_end", "end_addr"):
        if w.get(k) is not None:
            return (si, int(w[k], 16) if isinstance(w[k], str) else int(w[k]))
    for k in ("size", "size_bytes", "len", "byte_len", "bytes"):
        if w.get(k) is not None:
            return (si, si + int(w[k]))
    return (si, fdes[si]) if si in fdes else None


def check_disjointness(windows: list[dict], fdes: dict[int, int]) -> None:
    _exact_list(windows, "windows")
    _exact_dict(fdes, "fdes")
    own: list[tuple[int, int, str]] = []
    for w in windows:
        s = int(w["start_va"], 16)
        e = int(w["end_va"], 16)
        for ps, pe, plabel in own:
            if s < pe and ps < e:
                raise AssertionError(f"internal overlap {w['label']} vs {plabel}")
        own.append((s, e, w["label"]))

    bw = json.loads(BYTE_WINDOWS_PATH.read_text(encoding="utf-8"))
    for ew in bw.get("windows", []):
        iv = extract_interval(ew, fdes)
        if not iv:
            continue
        es, ee = iv
        is_dep = "dependency" in ew
        for s, e, label in own:
            if s < ee and es < e:
                if is_dep or (s, e) != (es, ee):
                    raise AssertionError(
                        f"overlap with byte-windows.json ({'dep' if is_dep else 'fp'}): "
                        f"{label} 0x{s:x}..0x{e:x} vs 0x{es:x}..0x{ee:x}"
                    )

    patterns = [
        "*byte-matches*",
        "*gate-closure*",
        "*thinlto*",
        "*100pct*",
        "*census*",
    ]
    seen_paths: set[Path] = set()
    for pat in patterns:
        for fname in ("records.json", "census.json"):
            for p_str in sorted(glob.glob(str(REPO / "research" / "work-items" / pat / fname))):
                p = Path(p_str).resolve()
                if p == RECORDS_PATH.resolve() or p in seen_paths:
                    continue
                seen_paths.add(p)
                d = json.loads(p.read_text(encoding="utf-8"))
                for key in ("windows", "matches", "byte_matches", "compiled_matches"):
                    for ew in d.get(key, []) if isinstance(d.get(key), list) else []:
                        if not isinstance(ew, dict):
                            continue
                        iv = extract_interval(ew, fdes)
                        if not iv:
                            continue
                        es, ee = iv
                        for s, e, label in own:
                            if s < ee and es < e:
                                raise AssertionError(
                                    f"overlap with sibling packet {p.parent.name}: "
                                    f"{label} 0x{s:x}..0x{e:x} vs 0x{es:x}..0x{ee:x}"
                                )


def is_first_party_symbol(sym: str) -> bool:
    _exact_str(sym, "sym")
    if any(bad in sym for bad in ("simd_contains", "StringError", "drop_in_place", "write_fmt", "call_once_force")):
        return False
    return "db_cgu_logic" in sym or "check_db_home_" in sym


def build_records_and_bodies(
    data115: bytes,
    sections115: dict[str, tuple[int, int, int]],
    fdes: dict[int, int],
    target_dir: Path | None = None,
) -> tuple[dict, bytes]:
    _exact_image_data(data115, "data115")
    _exact_dict(sections115, "sections115")
    _exact_dict(fdes, "fdes")
    if target_dir is not None:
        _exact_path(target_dir, "target_dir")
    text_va, text_off, _ = sections115[".text"]
    compiled, rustc_ver = compile_thinlto_jemalloc(target_dir=target_dir)

    windows = []
    bodies = bytearray()
    total_raw = 0
    raw_equal_windows = 0

    for comp, label, kind, s, e in WINDOW_SPECS:
        sz = e - s
        if fdes.get(s) != e:
            raise AssertionError(f"FDE mismatch for {label}: 0x{s:x}..0x{e:x}")
        tbytes = data115[text_off + (s - text_va) : text_off + (e - text_va)]
        found = None
        for sym, cbytes, roffs in compiled:
            if len(cbytes) != sz or not is_first_party_symbol(sym):
                continue
            ro_set = set(roffs)
            if any(cbytes[i] != tbytes[i] and i not in ro_set for i in range(sz)):
                continue
            raw_eq = sum(1 for i in range(sz) if cbytes[i] == tbytes[i])
            if found is None or raw_eq > found[3]:
                found = (sym, cbytes, roffs, raw_eq)
        if found is None:
            raise AssertionError(f"No 0-diff first-party compiled match for {label} 0x{s:x}..0x{e:x} ({sz} B)")
        sym, cbytes, roffs, raw_eq = found
        body_off = len(bodies)
        bodies.extend(cbytes)
        if raw_eq == sz:
            raw_equal_windows += 1
        total_raw += raw_eq
        windows.append(
            {
                "component": comp,
                "label": label,
                "kind": kind,
                "compiled_section": sym,
                "start_va": f"0x{s:x}",
                "end_va": f"0x{e:x}",
                "size": sz,
                "body_offset": body_off,
                "raw_equal_bytes": raw_eq,
                "relocation_offsets": roffs,
                "target_sha256": hashlib.sha256(tbytes).hexdigest(),
                "compiled_sha256": hashlib.sha256(cbytes).hexdigest(),
            }
        )

    rec = {
        "schema_version": 1,
        "work_item": "RE-009-node115-db-cgu-logic-byte-matches",
        "target_binary": {
            "path": EXPECTED_BINARY_PATH,
            "size": EXPECTED_BINARY_SIZE,
            "sha256": EXPECTED_BINARY_SHA256,
        },
        "toolchain": {
            "rustc_version": rustc_ver,
            "edition": "2021",
            "profile": "opt-level=3, overflow-checks=true, lto=thin",
            "allocator": "tikv-jemallocator = 0.6.0",
        },
        "bodies_file": "bodies.bin",
        "bodies_sha256": hashlib.sha256(bytes(bodies)).hexdigest(),
        "rodata_anchors": [
            {"name": name, "va": f"0x{va:x}", "ascii": txt}
            for name, va, txt in RODATA_ANCHORS
        ],
        "summary": {
            "windows": len(windows),
            "total_bytes": len(bodies),
            "raw_equal_bytes": total_raw,
            "raw_equal_windows": raw_equal_windows,
            "storage_windows": len(windows),
            "storage_bytes": len(bodies),
        },
        "windows": windows,
    }
    return rec, bytes(bodies)


def verify_records(
    records: dict,
    bodies: bytes,
    data115: bytes,
    sections115: dict[str, tuple[int, int, int]],
    fdes: dict[int, int],
) -> None:
    _exact_dict(records, "records")
    _exact_image_data(bodies, "bodies")
    _exact_image_data(data115, "data115")
    _exact_dict(sections115, "sections115")
    _exact_dict(fdes, "fdes")
    tb = records["target_binary"]
    if len(data115) != tb["size"]:
        raise AssertionError("target binary size mismatch")
    if hashlib.sha256(data115).hexdigest() != tb["sha256"]:
        raise AssertionError("target binary sha256 mismatch")
    if hashlib.sha256(bodies).hexdigest() != records["bodies_sha256"]:
        raise AssertionError("bodies_sha256 mismatch")

    text_va, text_off, text_sz = sections115[".text"]
    ro_va, ro_off, ro_sz = sections115[".rodata"]

    for anc in records["rodata_anchors"]:
        va = int(anc["va"], 16)
        want = anc["ascii"].encode("ascii")
        if not (ro_va <= va and va + len(want) <= ro_va + ro_sz):
            raise AssertionError(f"rodata anchor out of bounds: {anc['name']}")
        got = data115[ro_off + (va - ro_va) : ro_off + (va - ro_va) + len(want)]
        if got != want:
            raise AssertionError(f"rodata anchor mismatch for {anc['name']}: {got!r} != {want!r}")

    windows = records["windows"]
    check_disjointness(windows, fdes)

    tot_bytes = tot_raw = raw_wins = 0
    for w in windows:
        s = int(w["start_va"], 16)
        e = int(w["end_va"], 16)
        sz = int(w["size"])
        boff = int(w["body_offset"])
        if e - s != sz or fdes.get(s) != e:
            raise AssertionError(f"FDE mismatch for {w['label']}")
        if not (text_va <= s and e <= text_va + text_sz):
            raise AssertionError(f"out of .text: {w['label']}")
        if not is_first_party_symbol(w["compiled_section"]):
            raise AssertionError(f"non-first-party compiled_section: {w['compiled_section']}")

        tbytes = data115[text_off + (s - text_va) : text_off + (e - text_va)]
        if hashlib.sha256(tbytes).hexdigest() != w["target_sha256"]:
            raise AssertionError(f"target_sha256 mismatch for {w['label']}")

        cbytes = bodies[boff : boff + sz]
        if len(cbytes) != sz or hashlib.sha256(cbytes).hexdigest() != w["compiled_sha256"]:
            raise AssertionError(f"compiled body mismatch for {w['label']}")

        ro_set = set(w["relocation_offsets"])
        non_reloc = [i for i in range(sz) if cbytes[i] != tbytes[i] and i not in ro_set]
        if non_reloc:
            raise AssertionError(f"non-reloc byte diffs for {w['label']}: {non_reloc[:6]}")
        raw_eq = sum(1 for i in range(sz) if cbytes[i] == tbytes[i])
        if raw_eq != w["raw_equal_bytes"]:
            raise AssertionError(f"raw_equal_bytes mismatch for {w['label']}: {raw_eq} != {w['raw_equal_bytes']}")
        if raw_eq == sz:
            raw_wins += 1
        tot_bytes += sz
        tot_raw += raw_eq

    sm = records["summary"]
    if (
        sm["windows"] != len(windows)
        or sm["total_bytes"] != tot_bytes
        or sm["raw_equal_bytes"] != tot_raw
        or sm["raw_equal_windows"] != raw_wins
    ):
        raise AssertionError("summary totals mismatch")


def run_negative_controls(
    records: dict,
    bodies: bytes,
    data115: bytes,
    sections115: dict[str, tuple[int, int, int]],
    fdes: dict[int, int],
) -> int:
    if type(records) is bool or type(records) is float or (isinstance(records, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(records) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("records must be exact")
    _exact_image_data(bodies, "bodies")
    _exact_image_data(data115, "data115")
    _exact_dict(sections115, "sections115")
    _exact_dict(fdes, "fdes")
    def mut_drop_reloc(r: dict) -> None:
        r["windows"][0]["relocation_offsets"] = r["windows"][0]["relocation_offsets"][1:]

    def mut_bad_fde(r: dict) -> None:
        r["windows"][0]["end_va"] = "0x1693221"
        r["windows"][0]["size"] = 561

    def mut_overlap(r: dict) -> None:
        r["windows"].append(copy.deepcopy(r["windows"][0]))

    def mut_bad_rodata(r: dict) -> None:
        r["rodata_anchors"][0]["ascii"] = "rocksdb.cur-size-all-mem-tableX"

    rejected = 0
    for name, fn in [
        ("drop_reloc", mut_drop_reloc),
        ("bad_fde", mut_bad_fde),
        ("internal_overlap", mut_overlap),
        ("bad_rodata", mut_bad_rodata),
    ]:
        mutated = copy.deepcopy(records)
        fn(mutated)
        try:
            verify_records(mutated, bodies, data115, sections115, fdes)
        except AssertionError:
            rejected += 1
        else:
            raise AssertionError(f"negative control {name} was NOT rejected")
    return rejected


def main() -> int:
    _exact_tables()
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true", help="Rebuild and write records.json + bodies.bin")
    ap.add_argument("--rebuild", action="store_true", help="Live-rebuild and assert byte-for-byte equality with bodies.bin")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    data115 = (REPO / EXPECTED_BINARY_PATH).read_bytes()
    sections115 = parse_elf_sections(data115)
    fdes = load_fde_map()
    cached_tdir = REPO / "work" / "target" / "storage-abci-logic"

    if args.generate:
        rec, bodies = build_records_and_bodies(data115, sections115, fdes, target_dir=cached_tdir)
        BODIES_PATH.write_bytes(bodies)
        RECORDS_PATH.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")

    records = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    bodies = BODIES_PATH.read_bytes()
    verify_records(records, bodies, data115, sections115, fdes)

    if args.rebuild:
        rebuilt_rec, rebuilt_bodies = build_records_and_bodies(data115, sections115, fdes, target_dir=cached_tdir)
        if rebuilt_bodies != bodies:
            raise AssertionError("Live ThinLTO+jemalloc rebuild bodies.bin differs from committed bodies.bin")
        if rebuilt_rec["summary"] != records["summary"]:
            raise AssertionError("Live ThinLTO+jemalloc rebuild summary differs from records.json")

    sm = records["summary"]
    msg = (
        f"PASS: {sm['windows']}/{sm['windows']} relocation-qualified, "
        f"{sm['total_bytes']} B ({sm['raw_equal_bytes']} raw-equal, {sm['raw_equal_windows']} 100%-raw; "
        f"storage {sm['storage_windows']}w/{sm['storage_bytes']}B; rebuild={args.rebuild})"
    )
    if args.self_test:
        neg = run_negative_controls(records, bodies, data115, sections115, fdes)
        msg += f", {neg}/{neg} negative controls rejected"
    print(msg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
