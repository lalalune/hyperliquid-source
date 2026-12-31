#!/usr/bin/env python3
"""Verify 7 strictly disjoint first-party ThinLTO + tikv-jemallocator storage & abci business-logic FDEs (3,990 B)."""

from __future__ import annotations

import argparse
import copy
import functools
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
if str(REPO / "tools") not in sys.path:
    sys.path.insert(0, str(REPO / "tools"))

import byte_progress  # noqa: E402
from census_evidence import owned_repeat_extents, repeats_owned_window  # noqa: E402

sys.path.append(str(REPO / "research" / "work-items" / "RE-001-node115-function-owners"))
from moved import restore  # noqa: E402  (windows moved between components since this packet was built)

RECORDS_PATH = HERE / "records.json"
BODIES_PATH = HERE / "bodies.bin"
FDE_TSV_PATH = REPO / "work" / "index" / "node-115-fde.tsv"

EXPECTED_BINARY_PATH = "artifacts/node/115/hl-node"
EXPECTED_BINARY_SIZE = 105896032
EXPECTED_BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WINDOW_SPECS = [
    (
        "storage",
        "db_hub_checkpoint_shard_1692ca0",
        "db/src/db_hub.rs DbHub::checkpoint_shard",
        "db_hub_checkpoint_shard",
        0x1692CA0,
        0x1692FE9,
    ),
    (
        "storage",
        "rocksdb_create_checkpoint_1698c00",
        "db/src/rocks_db.rs RocksDb::create_checkpoint",
        "rocksdb_create_checkpoint",
        0x1698C00,
        0x1698D08,
    ),
    (
        "abci",
        "abci_state_load_and_init_3c13520",
        "l1/src/abci/state.rs:123 load_abci_state_and_init",
        "abci_state_load_and_init",
        0x3C13520,
        0x3C13609,
    ),
    (
        "abci",
        "abci_state_serialize_closure_4e4a960",
        "l1/src/abci/state.rs:151 serialize_abci_state_closure (copy 1)",
        "abci_state_serialize_closure",
        0x4E4A960,
        0x4E4AC6F,
    ),
    (
        "abci",
        "abci_state_serialize_closure_4e4ac70",
        "l1/src/abci/state.rs:151 serialize_abci_state_closure (copy 2)",
        "abci_state_serialize_closure",
        0x4E4AC70,
        0x4E4AF7F,
    ),
    (
        "abci",
        "abci_hash_sig_tracker_prune_slow_5afa3b0",
        "l1/src/abci/hash_signature_tracker.rs:174,184 tracker_prune_slow (copy 1)",
        "tracker_prune_slow",
        0x5AFA3B0,
        0x5AFA5CF,
    ),
    (
        "abci",
        "abci_hash_sig_tracker_prune_slow_5afa5d0",
        "l1/src/abci/hash_signature_tracker.rs:174,184 tracker_prune_slow (copy 2)",
        "tracker_prune_slow",
        0x5AFA5D0,
        0x5AFA7EF,
    ),
]

RODATA_ANCHORS = [
    ("db_hub_src", 0x4378D8, "db/src/db_hub.rs"),
    ("rocks_db_src", 0x43D17D, "db/src/rocks_db.rs"),
    ("abci_state_src", 0x443168, "l1/src/abci/state.rs"),
    ("abci_tracker_src", 0x44D8E1, "l1/src/abci/hash_signature_tracker.rs"),
    ("remove_dir_tag", 0x4659E8, "remove_dir"),
    ("chrono_iso_fmt", 0x465AE2, "%Y-%m-%dT%H:%M:%S%.3fZ"),
    ("serialized_abci_state", 0x5F41EE, "serialized abci state"),
    ("warn_prefix", 0x4309A1, " WARN >>> "),
]

LOCATION_ANCHORS = [
    ("db_hub_loc_62", 0x64089C8, "db/src/db_hub.rs", 62, 41),
    ("db_hub_loc_66", 0x64089E0, "db/src/db_hub.rs", 66, 14),
    ("db_hub_loc_68", 0x64089F8, "db/src/db_hub.rs", 68, 14),
    ("abci_state_loc_123", 0x64767A8, "l1/src/abci/state.rs", 123, 37),
    ("abci_state_loc_151_17", 0x649D9C8, "l1/src/abci/state.rs", 151, 17),
    ("abci_state_loc_151_35", 0x649D9E0, "l1/src/abci/state.rs", 151, 35),
    ("abci_tracker_loc_174", 0x64BC830, "l1/src/abci/hash_signature_tracker.rs", 174, 42),
    ("abci_tracker_loc_184", 0x64BC848, "l1/src/abci/hash_signature_tracker.rs", 184, 22),
]

BASE_RS = r"""#![forbid(unsafe_code)]
use std::fmt;
use std::hint::black_box;
use std::num::NonZeroUsize;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RocksDbShard {
    Exchange,
    Rpc,
    EvmState,
}

impl fmt::Display for RocksDbShard {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Exchange => "Exchange",
            Self::Rpc => "Rpc",
            Self::EvmState => "EvmState",
        };
        f.write_str(s)
    }
}

#[inline(never)]
pub fn dir_exists(path: &str) -> bool {
    black_box(path);
    if black_box(false) {
        panic!("exists");
    }
    black_box(false)
}

#[inline(never)]
pub fn write_marker_file(path: &str, contents: &&str) -> anyhow::Result<()> {
    black_box((path, contents));
    if black_box(false) {
        return Err(anyhow::anyhow!("wmf"));
    }
    if black_box(false) {
        panic!("wmf");
    }
    Ok(())
}

#[inline(never)]
pub extern "C" fn rocksdb_checkpoint_destroy(ptr: NonZeroUsize) {
    black_box(ptr);
}

pub struct Drop8(pub u64);
impl Drop for Drop8 {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.0);
        if black_box(false) {
            panic!("d8");
        }
    }
}

pub struct Arg32 {
    pub s: String,
    pub extra: u64,
}

#[derive(Clone, Copy)]
pub struct NaiveDateTime {
    pub a: u32,
    pub b: u32,
    pub c: u32,
}

#[inline(never)]
pub fn current_wall_time() -> NaiveDateTime {
    if black_box(false) {
        panic!("time");
    }
    black_box(NaiveDateTime { a: 0, b: 0, c: 0 })
}

#[inline(never)]
pub fn log_formatted(args: fmt::Arguments<'_>) {
    black_box(args);
    if black_box(false) {
        panic!("log");
    }
}
"""

LIB_RS = r"""#![forbid(unsafe_code)]
use base_crate::{
    current_wall_time, dir_exists, log_formatted, rocksdb_checkpoint_destroy, write_marker_file,
    Arg32, Drop8, NaiveDateTime, RocksDbShard,
};
use std::collections::BTreeMap;
use std::fmt;
use std::hint::black_box;
use std::marker::PhantomData;
use std::num::NonZeroUsize;
use std::panic::Location;
use std::sync::{Arc, LazyLock};
use std::time::Instant;

static LAZY_FLAG: LazyLock<[u64; 3]> = LazyLock::new(|| {
    if black_box(false) {
        panic!("lazy");
    }
    black_box([0u64; 3])
});

// ===== 1. storage: db/src/db_hub.rs DbHub::checkpoint_shard (0x1692ca0, 841 B) =====
pub struct RocksDb {
    pub inner: u64,
}

impl RocksDb {
    #[inline(never)]
    fn create_checkpoint_stub(&self, path: &str) -> anyhow::Result<()> {
        black_box((&self.inner, path));
        if black_box(false) {
            return Err(anyhow::anyhow!("cp"));
        }
        if black_box(false) {
            panic!("cp");
        }
        Ok(())
    }
}

pub struct DbHub {
    pub pad: [u64; 3],
    pub dbs: BTreeMap<RocksDbShard, Arc<RocksDb>>,
}

#[inline(never)]
fn checkpoint_complete_marker(shard: RocksDbShard, dir: &str) -> String {
    black_box((shard, dir));
    if black_box(false) {
        panic!("marker");
    }
    String::new()
}

#[inline(never)]
fn wrap_dir_err(dir: &&str, err: std::io::Error) -> anyhow::Error {
    black_box((dir, &err));
    if black_box(false) {
        panic!("direrr");
    }
    anyhow::Error::from(err)
}

#[inline(always)]
fn ensure_dir_exists(dir: &str) -> anyhow::Result<()> {
    if !dir_exists(dir) {
        std::fs::create_dir_all(dir).map_err(|e| wrap_dir_err(&dir, e))?;
    }
    Ok(())
}

static EMPTY_STR: &str = "";

#[inline(never)]
pub fn db_hub_checkpoint_shard(hub: &DbHub, dir: &str, shard: RocksDbShard) {
    let start = Instant::now();
    ensure_dir_exists(dir).unwrap();
    let db = &**hub.dbs.get(&shard).unwrap();
    {
        let s = shard;
        let d = dir;
        let path = format!("{d}/{s}");
        db.create_checkpoint_stub(&path).unwrap();
    }
    let _ = *LAZY_FLAG;
    let _elapsed = start.elapsed();
    let marker = checkpoint_complete_marker(shard, dir);
    let _ = write_marker_file(&marker, &EMPTY_STR);
}

// ===== 2. storage: db/src/rocks_db.rs RocksDb::create_checkpoint (0x1698c00, 264 B) =====
pub struct RocksErr {
    pub msg: String,
}
impl fmt::Display for RocksErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}
impl fmt::Debug for RocksErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}
impl std::error::Error for RocksErr {}

pub struct CheckpointHandle(NonZeroUsize);
impl Drop for CheckpointHandle {
    #[inline(always)]
    fn drop(&mut self) {
        rocksdb_checkpoint_destroy(self.0);
    }
}

#[inline(never)]
fn checkpoint_new(db: &RocksDb) -> Result<CheckpointHandle, RocksErr> {
    black_box(db);
    if black_box(false) {
        panic!("cn");
    }
    if black_box(false) {
        return Err(RocksErr { msg: String::new() });
    }
    Ok(CheckpointHandle(NonZeroUsize::new(1).unwrap()))
}

#[inline(never)]
fn checkpoint_create(cp: &CheckpointHandle, dir: &str) -> Result<(), RocksErr> {
    black_box((cp, dir));
    if black_box(false) {
        panic!("cc");
    }
    if black_box(false) {
        return Err(RocksErr { msg: String::new() });
    }
    Ok(())
}

#[inline(never)]
fn remove_dir_tagged(dir: &&str, tag: &str, flag: bool) -> anyhow::Result<()> {
    black_box((dir, tag, flag));
    if black_box(false) {
        panic!("rmp");
    }
    if black_box(false) {
        return Err(anyhow::anyhow!("rm"));
    }
    Ok(())
}

#[inline(never)]
pub fn rocksdb_create_checkpoint(db: &RocksDb, dir: &str) -> anyhow::Result<()> {
    let cp = checkpoint_new(db)?;
    if dir_exists(dir) {
        let d = dir;
        let _ = remove_dir_tagged(&d, "remove_dir", false);
    }
    checkpoint_create(&cp, dir)?;
    Ok(())
}

// ===== 3. abci: l1/src/abci/state.rs:123 load_abci_state_and_init (0x3c13520, 233 B) =====
struct Drop24<T = ()>([u64; 3], PhantomData<T>);
impl<T> Drop for Drop24<T> {
    #[inline]
    fn drop(&mut self) {
        black_box(&mut self.0);
        if black_box(false) {
            panic!("d24a");
        }
        black_box(&mut self.0);
        if black_box(false) {
            panic!("d24b");
        }
        black_box(&mut self.0);
        if black_box(false) {
            panic!("d24c");
        }
        black_box(&mut self.0);
        if black_box(false) {
            panic!("d24d");
        }
        black_box(&mut self.0);
        if black_box(false) {
            panic!("d24e");
        }
        black_box(&mut self.0);
        if black_box(false) {
            panic!("d24f");
        }
    }
}

pub struct Arg48 {
    pub s: String,
    _d: Drop24<()>,
}

impl Arg48 {
    pub fn new(s: String) -> Self {
        Self {
            s,
            _d: Drop24([0; 3], PhantomData),
        }
    }
}

#[inline(never)]
pub fn init_state_from_loaded(loaded: Box<[u64; 4]>, a: Arg32, b: Arg48) -> Box<[u64; 4]> {
    black_box((&loaded, &a, &b));
    if black_box(false) {
        panic!("init");
    }
    loaded
}

#[track_caller]
#[inline(never)]
fn load_abci_state_res(a: u64, b: u64) -> anyhow::Result<Box<[u64; 4]>> {
    black_box((a, b, Location::caller()));
    if black_box(false) {
        panic!("load");
    }
    if black_box(false) {
        return Err(anyhow::anyhow!("err"));
    }
    Ok(Box::new([0; 4]))
}

#[inline(never)]
pub fn abci_state_load_and_init(
    a: u64,
    b: u64,
    arg3: Arg32,
    arg4: Arg48,
) -> anyhow::Result<Box<[u64; 4]>> {
    let x = load_abci_state_res(a, b)?;
    Ok(init_state_from_loaded(x, arg3, arg4))
}

// ===== 4. abci: l1/src/abci/state.rs:151 serialize closure (0x4e4a960, 0x4e4ac70 = 2 x 783 B) =====
#[derive(Clone, Copy)]
struct NodeLabel<T = ()>(&'static str, PhantomData<T>);
impl<T> fmt::Display for NodeLabel<T> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        black_box(self);
        if black_box(false) {
            panic!("nl");
        }
        f.write_str(self.0)
    }
}

static LAZY_LABEL: LazyLock<NodeLabel<()>> = LazyLock::new(|| {
    if black_box(false) {
        panic!("lbl");
    }
    black_box(NodeLabel("node", PhantomData))
});

pub struct AbciState {
    pub pad: [u64; 5],
    pub height: u64,
}

pub struct StateRef<'a>(pub &'a AbciState);

#[track_caller]
#[inline(never)]
fn serialize_abci_state(state: &StateRef<'_>, path: &str) -> anyhow::Result<()> {
    black_box((state, path, Location::caller()));
    if black_box(false) {
        panic!("ser");
    }
    if black_box(false) {
        return Err(anyhow::anyhow!("ser err"));
    }
    Ok(())
}

#[allow(dead_code)]
struct FormattedTime<T = ()> {
    date: u32,
    time: Option<(u32, u32)>,
    cached: Option<(String, u64)>,
    fmt: &'static str,
    a: u64,
    b: u64,
    _p: PhantomData<T>,
}

impl<T> fmt::Display for FormattedTime<T> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        black_box(self);
        if black_box(false) {
            panic!("ft");
        }
        f.write_str("t")
    }
}

#[inline(always)]
fn format_now() -> FormattedTime<()> {
    let now: NaiveDateTime = current_wall_time();
    FormattedTime {
        date: now.a,
        time: Some((now.b, now.c)),
        cached: None,
        fmt: "%Y-%m-%dT%H:%M:%S%.3fZ",
        a: 8,
        b: 0,
        _p: PhantomData,
    }
}

pub struct SaveClosureEnv<'a> {
    pub state: &'a &'a AbciState,
    pub path: &'a str,
}

#[inline(never)]
pub fn abci_state_serialize_closure(env: SaveClosureEnv<'_>) {
    let SaveClosureEnv {
        state: state_ref,
        path,
    } = env;
    let start = Instant::now();
    let state = *state_ref;
    let height = state.height;
    let r = StateRef(state);
    serialize_abci_state(&r, path).unwrap();
    let elapsed = start.elapsed().as_secs_f64();
    let elapsed = if elapsed.is_finite() { elapsed } else { 0.0 };
    let ft = format_now();
    let label: NodeLabel<()> = *LAZY_LABEL;
    let msg: &str = "serialized abci state______________________";
    log_formatted(format_args!(
        "{} WARN >>> {} @@ {} @@ [height: {:?}] @ [elapsed: {:?}]\n\n",
        ft, label, msg, &height, &elapsed
    ));
}

// ===== 5. abci: l1/src/abci/hash_signature_tracker.rs:174,184 prune slow (0x5afa3b0, 0x5afa5d0 = 2 x 543 B) =====
pub enum Opt1 {
    A(Vec<u64>),
    B,
}
pub struct BigItem96 {
    pub opt: Opt1,
    pub pad: [u64; 6],
    pub d1: Drop8,
    pub d2: Drop8,
    pub d3: Drop8,
}
pub struct Tracker {
    pub pad1: [u64; 12],
    pub sub: [u64; 4],
    pub max_height: u64,
    pub pad2: u64,
    pub sealed: u16,
}
pub struct TrackerCtx {
    pub pad1: [u64; 2],
    pub target_height: u64,
    pub pad2: [u64; 9],
    pub sub: u64,
}

#[inline(never)]
fn drain_pending(t: &mut Tracker, arg3: u64, extra: u64) -> Vec<(u64, BigItem96)> {
    black_box((t, arg3, extra));
    if black_box(false) {
        panic!("drain");
    }
    Vec::new()
}

#[inline(never)]
#[track_caller]
fn apply_item(sub: &mut [u64; 4], height: u64, ctx_sub: &u64) -> [u64; 3] {
    black_box((sub, height, ctx_sub, Location::caller()));
    if black_box(false) {
        panic!("apply");
    }
    black_box([0u64; 3])
}

#[inline(never)]
#[track_caller]
fn prune_below(t: &mut Tracker, cutoff: u64, extra: u64, opt_arg: Option<u64>) -> Vec<u64> {
    black_box((t, cutoff, extra, opt_arg, Location::caller()));
    if black_box(false) {
        panic!("prune");
    }
    Vec::new()
}

#[inline(never)]
pub fn tracker_prune_slow(t: &mut Tracker, ctx: &TrackerCtx, arg3: u64, extra: u64) {
    let pending = drain_pending(t, arg3, extra);
    for (height, _item) in pending {
        t.max_height = t.max_height.max(height);
        let _ = *LAZY_FLAG;
        let _ = apply_item(&mut t.sub, height, &ctx.sub);
        if height == ctx.target_height {
            t.sealed = 1;
        }
        let cutoff = height.saturating_sub(50_000);
        let _ = prune_below(t, cutoff, extra, None);
    }
}

#[inline(never)]
pub fn keep_alive_secondary_callers() {
    let d = black_box("alt");
    let _ = black_box(remove_dir_tagged(&d, black_box("other_tag"), black_box(true)));
    let _ = black_box(load_abci_state_res(black_box(3), black_box(4)));
    let st = black_box(AbciState {
        pad: [0; 5],
        height: 9,
    });
    let r = StateRef(&st);
    let _ = black_box(serialize_abci_state(&r, black_box("q")));
    let mut tr = black_box(Tracker {
        pad1: [0; 12],
        sub: [0; 4],
        max_height: 0,
        pad2: 0,
        sealed: 0,
    });
    let tctx = black_box(TrackerCtx {
        pad1: [0; 2],
        target_height: 10,
        pad2: [0; 9],
        sub: 0,
    });
    let _ = black_box(apply_item(&mut tr.sub, black_box(1), &tctx.sub));
    let _ = black_box(prune_below(
        &mut tr,
        black_box(0),
        black_box(0),
        black_box(Some(7)),
    ));
}
"""

MAIN_RS = r"""#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use base_crate::{Arg32, RocksDbShard};
use std::collections::BTreeMap;
use std::hint::black_box;
use storage_abci_w2::*;

fn main() {
    keep_alive_secondary_callers();

    let hub = black_box(DbHub {
        pad: [0; 3],
        dbs: BTreeMap::new(),
    });
    db_hub_checkpoint_shard(&hub, black_box("d"), black_box(RocksDbShard::Exchange));
    db_hub_checkpoint_shard(&hub, black_box("e"), black_box(RocksDbShard::Rpc));

    let rdb = black_box(RocksDb { inner: 1 });
    let _ = black_box(rocksdb_create_checkpoint(&rdb, black_box("cp")));

    let _ = black_box(abci_state_load_and_init(
        black_box(1),
        black_box(2),
        black_box(Arg32 {
            s: String::new(),
            extra: 0,
        }),
        black_box(Arg48::new(String::new())),
    ));

    let st = black_box(AbciState {
        pad: [0; 5],
        height: 7,
    });
    let strf = &st;
    let env = black_box(SaveClosureEnv {
        state: &strf,
        path: black_box("p"),
    });
    abci_state_serialize_closure(env);

    let mut tr = black_box(Tracker {
        pad1: [0; 12],
        sub: [0; 4],
        max_height: 0,
        pad2: 0,
        sealed: 0,
    });
    let tctx = black_box(TrackerCtx {
        pad1: [0; 2],
        target_height: 10,
        pad2: [0; 9],
        sub: 0,
    });
    tracker_prune_slow(&mut tr, &tctx, black_box(0), black_box(1));
    tracker_prune_slow(&mut tr, &tctx, black_box(2), black_box(3));
}
"""


def parse_elf_sections(data: bytes) -> dict[str, tuple[int, int, int]]:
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


def parse_obj_sections(obj: bytes) -> dict[str, tuple[bytes, list[dict]]]:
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

    relocs: dict[int, list[dict]] = {}
    for _idx, _name, stype, soff, ssz, sinfo in o_secs:
        if stype == 4:
            entries: list[dict] = []
            for p in range(soff, soff + ssz, 24):
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", obj, p)
                kind = r_info & 0xFFFFFFFF
                width = 8 if kind == 1 else 4
                entries.append(
                    {
                        "offset": r_offset,
                        "kind": kind,
                        "width": width,
                        "addend": r_addend,
                    }
                )
            relocs[sinfo] = entries

    by_name: dict[str, tuple[bytes, list[dict]]] = {}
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


def compile_thinlto_jemalloc(
    target_dir: Path | None = None,
) -> tuple[list[tuple[str, bytes, list[dict]]], str]:
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    with tempfile.TemporaryDirectory(prefix="node115-storage-abci-w2-") as td:
        root = Path(td)
        (root / "base_crate" / "src").mkdir(parents=True)
        (root / "storage_abci_w2" / "src").mkdir(parents=True)
        (root / "app" / "src").mkdir(parents=True)
        (root / "Cargo.toml").write_text(
            '[workspace]\nmembers = ["base_crate", "storage_abci_w2", "app"]\nresolver = "2"\n\n'
            '[profile.release]\nopt-level = 3\nlto = "thin"\noverflow-checks = true\n',
            encoding="utf-8",
        )
        (root / "base_crate" / "Cargo.toml").write_text(
            '[package]\nname = "base_crate"\nversion = "0.1.0"\nedition = "2021"\n\n'
            '[dependencies]\nanyhow = "1"\n',
            encoding="utf-8",
        )
        (root / "storage_abci_w2" / "Cargo.toml").write_text(
            '[package]\nname = "storage_abci_w2"\nversion = "0.1.0"\nedition = "2021"\n\n'
            '[dependencies]\nanyhow = "1"\nbase_crate = { path = "../base_crate" }\n',
            encoding="utf-8",
        )
        (root / "app" / "Cargo.toml").write_text(
            '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n'
            '[dependencies]\nanyhow = "1"\nbase_crate = { path = "../base_crate" }\n'
            'storage_abci_w2 = { path = "../storage_abci_w2" }\n'
            'tikv-jemallocator = "=0.6.0"\n',
            encoding="utf-8",
        )
        (root / "base_crate" / "src" / "lib.rs").write_text(BASE_RS, encoding="utf-8")
        (root / "storage_abci_w2" / "src" / "lib.rs").write_text(LIB_RS, encoding="utf-8")
        (root / "app" / "src" / "main.rs").write_text(MAIN_RS, encoding="utf-8")

        tdir = target_dir if target_dir is not None else (root / "target")
        deps = tdir / "release" / "deps"
        if deps.exists():
            for old_o in list(deps.glob("app-*.o")) + list(deps.glob("storage_abci_w2-*.o")):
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

        compiled: list[tuple[str, bytes, list[dict]]] = []
        for obj_path in sorted(deps.glob("app-*.storage_abci_w2*.rcgu.o")):
            for sym, (cbytes, rels) in parse_obj_sections(obj_path.read_bytes()).items():
                compiled.append((sym, cbytes, rels))
        if not compiled:
            raise AssertionError("ThinLTO + jemalloc build produced no ELF .text.* objects")
        return compiled, ver


def extract_interval(w: dict, fdes: dict[int, int]) -> tuple[int, int] | None:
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
    for k in ("size", "size_bytes", "len", "byte_len", "bytes", "length"):
        if w.get(k) is not None:
            return (si, si + int(w[k]))
    return (si, fdes[si]) if si in fdes else None


@functools.lru_cache(maxsize=1)
def live_registry() -> tuple[list[dict], dict[tuple[int, int], str]]:
    """The #115 rows of every registry shard, and the #115 digest at each extent that exactly one row holds."""
    windows = byte_progress.load_registry(REPO)["windows"]
    rows = [w for w in restore(windows) if w.get("target") == "node115"]
    return rows, owned_repeat_extents(REPO, {"windows": windows}, "node115-")


def check_disjointness(windows: list[dict], fdes: dict[int, int]) -> None:
    own: list[tuple[int, int, str, str]] = []
    for w in windows:
        s = int(w["start_va"], 16)
        e = int(w["end_va"], 16)
        for ps, pe, plabel, _pcomp in own:
            if s < pe and ps < e:
                raise AssertionError(f"internal overlap {w['label']} vs {plabel}")
        own.append((s, e, w["label"], w["component"]))

    digests = {(int(w["start_va"], 16), int(w["end_va"], 16)): w["target_sha256"] for w in windows}
    registered, held = live_registry()
    for ew in registered:
        iv = extract_interval(ew, fdes)
        if not iv:
            continue
        es, ee = iv
        is_dep = "dependency" in ew
        for s, e, label, comp in own:
            if s < ee and es < e:
                if (is_dep or (s, e) != (es, ee) or ew.get("component") != comp
                        or ew["target_body_sha256"] != digests[(s, e)]):
                    raise AssertionError(
                        f"overlap with byte-windows.json ({'dep' if is_dep else 'fp'}): "
                        f"{label} 0x{s:x}..0x{e:x} vs 0x{es:x}..0x{ee:x}"
                    )

    # The registry holds the claims: a later packet may measure one of these registered windows again.
    repeats = {span: digest for span, digest in held.items() if digests.get(span) == digest}
    patterns = [
        "*byte-matches*",
        "*gate-closure*",
        "*thinlto*",
        "*100pct*",
        "*census*",
        "*wave*",
        "*identity*",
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
                if isinstance(d, list):
                    item_lists = [d]
                elif isinstance(d, dict):
                    item_lists = [d.get(key, []) for key in ("windows", "matches", "byte_matches", "compiled_matches")]
                else:
                    continue
                for items in item_lists:
                    if not isinstance(items, list):
                        continue
                    for ew in items:
                        if not isinstance(ew, dict):
                            continue
                        iv = extract_interval(ew, fdes)
                        if not iv:
                            continue
                        es, ee = iv
                        for s, e, label, _comp in own:
                            if s < ee and es < e and not repeats_owned_window(repeats, ew, es, ee):
                                raise AssertionError(
                                    f"overlap with sibling packet {p.parent.name}: "
                                    f"{label} 0x{s:x}..0x{e:x} vs 0x{es:x}..0x{ee:x}"
                                )


def is_first_party_symbol(sym: str, fn_token: str | None = None) -> bool:
    if any(
        bad in sym
        for bad in (
            "drop_in_place",
            "write_fmt",
            "call_once_force",
            "core3ptr",
            "alloc",
            "std4sync",
            "anyhow",
        )
    ):
        return False
    if "storage_abci_w2" not in sym:
        return False
    if fn_token is not None and fn_token not in sym:
        return False
    return True


def verify_location_anchors(
    data115: bytes,
    sections115: dict[str, tuple[int, int, int]],
    loc_anchors: list[dict],
) -> None:
    ro_va, ro_off, ro_sz = sections115[".rodata"]
    dr_va, dr_off, dr_sz = sections115[".data.rel.ro"]
    rela_va, rela_off, rela_sz = sections115[".rela.dyn"]
    _ = rela_va

    rel_map: dict[int, int] = {}
    for off in range(rela_off, rela_off + rela_sz, 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", data115, off)
        if (r_info & 0xFFFFFFFF) == 8:
            rel_map[r_off] = r_add

    for loc in loc_anchors:
        va = int(loc["va"], 16)
        if not (dr_va <= va and va + 24 <= dr_va + dr_sz):
            raise AssertionError(f"location anchor out of .data.rel.ro: {loc['name']}")
        ptr = rel_map.get(va)
        if ptr is None or not (ro_va <= ptr < ro_va + ro_sz):
            raise AssertionError(f"location anchor missing .rela.dyn string ptr: {loc['name']}")
        ln, line, col = struct.unpack_from("<QII", data115, dr_off + (va - dr_va) + 8)
        got_file = data115[ro_off + (ptr - ro_va) : ro_off + (ptr - ro_va) + ln].decode("ascii")
        if (got_file, line, col) != (loc["file"], int(loc["line"]), int(loc["col"])):
            raise AssertionError(
                f"location anchor mismatch for {loc['name']}: "
                f"{got_file}:{line}:{col} != {loc['file']}:{loc['line']}:{loc['col']}"
            )


def build_records_and_bodies(
    data115: bytes,
    sections115: dict[str, tuple[int, int, int]],
    fdes: dict[int, int],
    target_dir: Path | None = None,
) -> tuple[dict, bytes]:
    text_va, text_off, _ = sections115[".text"]
    compiled, rustc_ver = compile_thinlto_jemalloc(target_dir=target_dir)

    windows = []
    bodies = bytearray()
    total_raw = 0
    raw_equal_windows = 0
    by_comp: dict[str, list[int]] = {"storage": [0, 0], "abci": [0, 0]}

    for comp, label, kind, fn_token, s, e in WINDOW_SPECS:
        sz = e - s
        if fdes.get(s) != e:
            raise AssertionError(f"FDE mismatch for {label}: 0x{s:x}..0x{e:x}")
        tbytes = data115[text_off + (s - text_va) : text_off + (e - text_va)]
        found = None
        for sym, cbytes, rels in compiled:
            if len(cbytes) != sz or not is_first_party_symbol(sym, fn_token):
                continue
            cmp = byte_progress.compare(cbytes, tbytes, rels)
            if not cmp["relocation_qualified"] or cmp["non_relocation_difference_offsets"]:
                continue
            raw_eq = int(cmp["raw_equal_bytes"])
            if found is None or raw_eq > found[3]:
                found = (sym, cbytes, rels, raw_eq)
        if found is None:
            raise AssertionError(
                f"No 0-diff first-party compiled match for {label} ({fn_token}) 0x{s:x}..0x{e:x} ({sz} B)"
            )
        sym, cbytes, rels, raw_eq = found
        body_off = len(bodies)
        bodies.extend(cbytes)
        if raw_eq == sz:
            raw_equal_windows += 1
        total_raw += raw_eq
        by_comp[comp][0] += 1
        by_comp[comp][1] += sz
        windows.append(
            {
                "component": comp,
                "label": label,
                "kind": kind,
                "fn_token": fn_token,
                "compiled_section": sym,
                "start_va": f"0x{s:x}",
                "end_va": f"0x{e:x}",
                "size": sz,
                "body_offset": body_off,
                "raw_equal_bytes": raw_eq,
                "relocations": rels,
                "target_sha256": hashlib.sha256(tbytes).hexdigest(),
                "compiled_sha256": hashlib.sha256(cbytes).hexdigest(),
            }
        )

    rec = {
        "schema_version": 1,
        "work_item": "RE-009-node115-storage-abci-logic-wave2-byte-matches",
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
        "location_anchors": [
            {"name": name, "va": f"0x{va:x}", "file": f, "line": ln, "col": col}
            for name, va, f, ln, col in LOCATION_ANCHORS
        ],
        "summary": {
            "windows": len(windows),
            "total_bytes": len(bodies),
            "raw_equal_bytes": total_raw,
            "raw_equal_windows": raw_equal_windows,
            "storage_windows": by_comp["storage"][0],
            "storage_bytes": by_comp["storage"][1],
            "abci_windows": by_comp["abci"][0],
            "abci_bytes": by_comp["abci"][1],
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

    verify_location_anchors(data115, sections115, records["location_anchors"])

    windows = records["windows"]
    tot_bytes = tot_raw = raw_wins = 0
    by_comp: dict[str, list[int]] = {"storage": [0, 0], "abci": [0, 0]}
    for w in windows:
        s = int(w["start_va"], 16)
        e = int(w["end_va"], 16)
        sz = int(w["size"])
        boff = int(w["body_offset"])
        comp = w["component"]
        if comp not in ("storage", "abci"):
            raise AssertionError(f"unexpected component {comp!r} for {w['label']}")
        if e - s != sz or fdes.get(s) != e:
            raise AssertionError(f"FDE mismatch for {w['label']}")
        if not (text_va <= s and e <= text_va + text_sz):
            raise AssertionError(f"out of .text: {w['label']}")
        if not is_first_party_symbol(w["compiled_section"], w.get("fn_token")):
            raise AssertionError(f"non-first-party compiled_section: {w['compiled_section']}")

        tbytes = data115[text_off + (s - text_va) : text_off + (e - text_va)]
        if hashlib.sha256(tbytes).hexdigest() != w["target_sha256"]:
            raise AssertionError(f"target_sha256 mismatch for {w['label']}")

        cbytes = bodies[boff : boff + sz]
        if len(cbytes) != sz or hashlib.sha256(cbytes).hexdigest() != w["compiled_sha256"]:
            raise AssertionError(f"compiled body mismatch for {w['label']}")

        cmp = byte_progress.compare(cbytes, tbytes, w["relocations"])
        if not cmp["relocation_qualified"] or cmp["non_relocation_difference_offsets"]:
            raise AssertionError(
                f"byte_progress.compare failed for {w['label']}: "
                f"diffs={cmp['non_relocation_difference_offsets'][:6]}"
            )
        raw_eq = int(cmp["raw_equal_bytes"])
        if raw_eq != w["raw_equal_bytes"]:
            raise AssertionError(f"raw_equal_bytes mismatch for {w['label']}: {raw_eq} != {w['raw_equal_bytes']}")
        if raw_eq == sz:
            raw_wins += 1
        tot_bytes += sz
        tot_raw += raw_eq
        by_comp[comp][0] += 1
        by_comp[comp][1] += sz

    # After the per-window checks, so that a wrong FDE end is still refused as such.
    check_disjointness(windows, fdes)

    sm = records["summary"]
    if (
        sm["windows"] != len(windows)
        or sm["total_bytes"] != tot_bytes
        or sm["raw_equal_bytes"] != tot_raw
        or sm["raw_equal_windows"] != raw_wins
        or sm["storage_windows"] != by_comp["storage"][0]
        or sm["storage_bytes"] != by_comp["storage"][1]
        or sm["abci_windows"] != by_comp["abci"][0]
        or sm["abci_bytes"] != by_comp["abci"][1]
    ):
        raise AssertionError("summary totals mismatch")


def run_negative_controls(
    records: dict,
    bodies: bytes,
    data115: bytes,
    sections115: dict[str, tuple[int, int, int]],
    fdes: dict[int, int],
) -> int:
    def mut_drop_reloc(r: dict) -> None:
        r["windows"][0]["relocations"] = r["windows"][0]["relocations"][1:]

    def mut_bad_fde(r: dict) -> None:
        r["windows"][0]["end_va"] = "0x1692fea"
        r["windows"][0]["size"] = 842

    def mut_overlap(r: dict) -> None:
        r["windows"].append(copy.deepcopy(r["windows"][0]))

    def mut_bad_location(r: dict) -> None:
        r["location_anchors"][0]["line"] = 99999

    rejected = 0
    for name, fn in [
        ("drop_reloc", mut_drop_reloc),
        ("bad_fde", mut_bad_fde),
        ("internal_overlap", mut_overlap),
        ("bad_location", mut_bad_location),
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
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true", help="Rebuild and write records.json + bodies.bin")
    ap.add_argument(
        "--rebuild",
        action="store_true",
        help="Live-rebuild and assert byte-for-byte equality with bodies.bin",
    )
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    data115 = (REPO / EXPECTED_BINARY_PATH).read_bytes()
    sections115 = parse_elf_sections(data115)
    fdes = load_fde_map()
    cached_tdir = REPO / "work" / "target" / "storage-abci-logic"

    if args.generate:
        rec, bodies = build_records_and_bodies(data115, sections115, fdes, target_dir=cached_tdir)
        BODIES_PATH.write_bytes(bodies)
        RECORDS_PATH.write_text(json.dumps(rec, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    records = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    bodies = BODIES_PATH.read_bytes()
    verify_records(records, bodies, data115, sections115, fdes)

    if args.rebuild:
        rebuilt_rec, rebuilt_bodies = build_records_and_bodies(
            data115, sections115, fdes, target_dir=cached_tdir
        )
        if rebuilt_bodies != bodies:
            raise AssertionError("Live ThinLTO+jemalloc rebuild bodies.bin differs from committed bodies.bin")
        if rebuilt_rec["summary"] != records["summary"]:
            raise AssertionError("Live ThinLTO+jemalloc rebuild summary differs from records.json")

    sm = records["summary"]
    msg = (
        f"PASS: {sm['windows']}/{sm['windows']} relocation-qualified, "
        f"{sm['total_bytes']} B ({sm['raw_equal_bytes']} raw-equal, {sm['raw_equal_windows']} 100%-raw; "
        f"storage {sm['storage_windows']}w/{sm['storage_bytes']}B, "
        f"abci {sm['abci_windows']}w/{sm['abci_bytes']}B; rebuild={args.rebuild})"
    )
    if args.self_test:
        neg = run_negative_controls(records, bodies, data115, sections115, fdes)
        msg += f", {neg}/{neg} negative controls rejected"
    print(msg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
