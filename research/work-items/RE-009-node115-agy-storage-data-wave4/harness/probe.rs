#![forbid(unsafe_code)]
//! Zero-Cargo, `#![forbid(unsafe_code)]` Rust 1.95.0 probe emitting all 36 non-Location
//! remaining `.rodata` and `.data.rel.ro` items referenced by first-party `storage`
//! functions in Linux x86-64 node #115 (the 37th item, `revm-bytecode` `Location`, is in
//! `revm_loc.rs` so `--remap-path-prefix` reproduces the exact path, line, and column).

use std::collections::BTreeMap;
use std::fmt::{self, Write};

pub const KECCAK_EMPTY: [u8; 32] = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c,
    0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b,
    0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

#[derive(Debug)]
pub enum RocksDbShard {
    Exchange,
    Rpc,
    EvmState,
}

#[derive(Debug)]
pub enum RmpEncodeErrorKind {
    InvalidDataWrite,
}

#[allow(dead_code)]
pub enum DecodeErrorShape {
    InvalidMarkerRead(std::io::Error),
    InvalidDataRead(std::io::Error),
    TypeMismatch(u8),
    OutOfRange,
    LengthMismatch(u32),
    Uncategorized(String),
    Syntax(String),
    Utf8Error(std::str::Utf8Error),
    DepthLimitExceeded,
}

// 29 DbKind two-byte table prefixes in exact discriminant order (from RE-009-i3910-storage-routing-data).
pub static DB_KIND_PREFIXES: [&[u8; 2]; 29] = [
    b"cA", b"lu", b"nf", b"bi", b"Ps", b"uf", b"aT", b"rh", b"et", b"fH",
    b"aH", b"oh", b"ts", b"th", b"up", b"ua", b"se", b"gP", b"de", b"dr",
    b"vb", b"Et", b"En", b"Eb", b"so", b"sq", b"Ea", b"Ec", b"Es",
];

pub static SHARD_NAME_PTRS: [&[u8]; 3] = [b"Exchange", b"Rpc", b"EvmState"];
pub static SHARD_NAME_BYTES_EXCHANGE: &[u8; 8] = b"Exchange";
pub static SHARD_NAME_BYTES_RPC: &[u8; 3] = b"Rpc";
pub static SHARD_NAME_BYTES_EVMSTATE: &[u8; 8] = b"EvmState";

pub static STR_EVM_ARCHIVE_BLOCK_EXPECTED: &str = "struct EvmArchiveBlock with 5 elements";
pub static STR_FILE_SNAPSHOT_L4_EXPECTED: &str =
    "struct variant FileSnapshotRequest::L4Snapshots with 4 elements";
pub static STR_EVM_ARCHIVE_BLOCK: &str = "evm_archive_block";

#[repr(C)]
pub struct BytesVtableShape {
    pub clone: fn(usize) -> usize,
    pub to_vec: fn(usize) -> usize,
    pub to_mut: fn(usize) -> usize,
    pub is_unique: fn(usize) -> bool,
    pub drop_fn: fn(usize),
}

fn vt_clone(x: usize) -> usize { x.wrapping_add(1) }
fn vt_to_vec(x: usize) -> usize { x.wrapping_add(2) }
fn vt_to_mut(x: usize) -> usize { x.wrapping_add(3) }
fn vt_is_unique(x: usize) -> bool { x == 1 }
fn vt_drop(x: usize) { let _ = std::hint::black_box(x); }

pub static BYTES_VTABLE_SHAPE: BytesVtableShape = BytesVtableShape {
    clone: vt_clone,
    to_vec: vt_to_vec,
    to_mut: vt_to_mut,
    is_unique: vt_is_unique,
    drop_fn: vt_drop,
};

pub struct AnyhowSize8(pub Option<Box<u64>>);
impl fmt::Debug for AnyhowSize8 {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

pub struct RocksErrSize24(pub String);
impl fmt::Debug for RocksErrSize24 {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[inline(never)]
pub fn emit_fmt_create_dir(out: &mut String, dir: &str) {
    let _ = write!(out, "Failed to create RocksDB directory: `{}`.", dir);
}

#[inline(never)]
pub fn emit_fmt_lt_hashes(out: &mut String, base: &str) {
    let _ = write!(out, "{}/lt_hashes.json", base);
}

#[inline(never)]
pub fn emit_fmt_alt_hex(out: &mut String, x: u64) {
    let _ = write!(out, "{:#x}", x);
}

#[inline(never)]
pub fn emit_result_unwrap(r: Result<u64, u64>) -> u64 {
    r.unwrap()
}

#[inline(never)]
pub fn emit_btree_index(m: &BTreeMap<u64, u64>, k: u64) -> u64 {
    m[&k]
}

#[inline(never)]
pub fn emit_shard_debug(s: &RocksDbShard, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Debug::fmt(s, f)
}

#[inline(never)]
pub fn emit_invalid_data_write(k: &RmpEncodeErrorKind, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Debug::fmt(k, f)
}

#[inline(never)]
pub fn emit_decode_err_drop(e: DecodeErrorShape) -> u64 {
    drop(e);
    std::hint::black_box(1)
}

#[inline(never)]
pub fn emit_keccak_full() -> [u8; 32] {
    std::hint::black_box(KECCAK_EMPTY)
}

#[inline(never)]
pub fn emit_keccak_hi_match(x: &[u8; 16]) -> bool {
    *x == KECCAK_EMPTY[16..32]
}

#[inline(never)]
pub fn emit_keccak_lo_match(x: &[u8; 16]) -> bool {
    *x == KECCAK_EMPTY[0..16]
}

#[inline(never)]
pub fn emit_field_chunks(s: &[u8], which: usize) -> (u32, &'static [u8]) {
    let mut acc = 0u32;
    if s == b"highest_precompi" { acc |= 1; }
    if s == b"read_precompile_" { acc |= 2; }
    if s == b"ecompile_address" { acc |= 4; }
    if s == b"precompile_calls" { acc |= 8; }
    let lit: &'static [u8] = match which {
        0 => b"receipts",
        1 => b"block",
        2 => b"rmp",
        3 => b"b",
        4 => b"c",
        5 => b"%Y-%m-%dT%H:%M:%S%.3fZ",
        6 => b"index",
        _ => b"evm_block_and_receipts",
    };
    (acc, lit)
}

#[inline(never)]
pub fn emit_vtables(a: &AnyhowSize8, r: &RocksErrSize24) -> (&'static dyn fmt::Debug, &'static dyn fmt::Debug) {
    let _ = (a, r);
    static A: AnyhowSize8 = AnyhowSize8(None);
    static R: RocksErrSize24 = RocksErrSize24(String::new());
    (&A as &dyn fmt::Debug, &R as &dyn fmt::Debug)
}

#[inline(never)]
pub fn emit_tables() -> usize {
    (std::ptr::from_ref(&DB_KIND_PREFIXES) as usize)
        ^ (std::ptr::from_ref(&SHARD_NAME_PTRS) as usize)
        ^ (std::ptr::from_ref(&STR_EVM_ARCHIVE_BLOCK_EXPECTED) as usize)
        ^ (std::ptr::from_ref(&STR_FILE_SNAPSHOT_L4_EXPECTED) as usize)
        ^ (std::ptr::from_ref(&STR_EVM_ARCHIVE_BLOCK) as usize)
        ^ (std::ptr::from_ref(&BYTES_VTABLE_SHAPE) as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_semantics() {
        let mut s = String::new();
        emit_fmt_create_dir(&mut s, "/tmp/db");
        assert_eq!(s, "Failed to create RocksDB directory: `/tmp/db`.");
        s.clear();
        emit_fmt_lt_hashes(&mut s, "/data");
        assert_eq!(s, "/data/lt_hashes.json");
        s.clear();
        emit_fmt_alt_hex(&mut s, 0x2a);
        assert_eq!(s, "0x2a");
        assert_eq!(emit_field_chunks(b"highest_precompi", 6), (1, b"index".as_slice()));
        assert_eq!(emit_field_chunks(b"precompile_calls", 7), (8, b"evm_block_and_receipts".as_slice()));
        assert_eq!(DB_KIND_PREFIXES.len(), 29);
        assert_eq!(SHARD_NAME_PTRS, [b"Exchange".as_slice(), b"Rpc", b"EvmState"]);
    }
}
