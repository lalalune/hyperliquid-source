#![forbid(unsafe_code)]
#![allow(dead_code)]
//! First-party `consensus` `bincode-fork::Encode` implementations (`L1Map` + `SignedBlock`)
//! for Linux x86-64 node #115.
//!
//! Target binary: `artifacts/node/115/hl-node`
//! SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
//!
//! Compiled under `rustc +1.95.0 --edition=2021 --crate-type=rlib -C opt-level=3
//! -C overflow-checks=yes -C relocation-model=pie -C lto=off --emit=obj` with zero
//! external crates.io dependencies.

use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::time::Duration;

#[derive(Debug)]
pub enum EncodeError {
    UnexpectedEnd,
    SizeOverflow,
    AllocationFailed,
    Io { inner: std::io::Error, index: usize },
    Other(&'static str),
    OtherString(String),
    InvalidSystemTime { duration: Duration },
    Serde(String),
}

#[repr(C)]
pub struct VecWriter {
    pub buf: Vec<u8>,
}

#[repr(C)]
pub struct SizeWriter {
    pub bytes_written: usize,
}

#[repr(C)]
pub struct EncVec {
    pub cfg: [u64; 2],
    pub w: VecWriter,
}

#[repr(C)]
pub struct EncSize {
    pub cfg: [u64; 2],
    pub w: SizeWriter,
}

#[repr(C)]
pub struct EncRefSize<'a> {
    pub cfg: [u64; 2],
    pub w: &'a mut SizeWriter,
}

#[repr(C)]
pub struct SigRef<'a> {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: &'a u8,
}

#[repr(C)]
pub struct Signature {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}

#[repr(C)]
pub struct BlockStub {
    pub data: [u64; 38],
}

#[repr(C)]
pub struct SignedBlock {
    pub block: BlockStub,
    pub sig: Signature,
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

#[inline(never)]
pub fn ext_bt_refsize(
    m: &BTreeMap<[u8; 20], (u64, Signature)>,
    e: &mut EncRefSize<'_>,
) -> Result<(), EncodeError> {
    black_box((m, e));
    black_box(Ok(()))
}

#[inline(never)]
pub fn ext_vd_refsize(
    v: &VecDeque<([u8; 20], (u64, Signature))>,
    e: &mut EncRefSize<'_>,
) -> Result<(), EncodeError> {
    black_box((v, e));
    black_box(Ok(()))
}

#[inline(never)]
pub fn ext_bt_size(
    m: &BTreeMap<[u8; 20], (u64, Signature)>,
    e: &mut EncSize,
) -> Result<(), EncodeError> {
    black_box((m, e));
    black_box(Ok(()))
}

#[inline(never)]
pub fn ext_vd_size(
    v: &VecDeque<([u8; 20], (u64, Signature))>,
    e: &mut EncSize,
) -> Result<(), EncodeError> {
    black_box((v, e));
    black_box(Ok(()))
}

#[inline(never)]
pub fn ext_bt_vec(
    m: &BTreeMap<[u8; 20], (u64, Signature)>,
    e: &mut EncVec,
) -> Result<(), EncodeError> {
    black_box((m, e));
    black_box(Ok(()))
}

#[inline(never)]
pub fn ext_vd_vec(
    v: &VecDeque<([u8; 20], (u64, Signature))>,
    e: &mut EncVec,
) -> Result<(), EncodeError> {
    black_box((v, e));
    black_box(Ok(()))
}

#[inline(never)]
pub fn l1map_encode_refsize(
    m: &L1Map<[u8; 20], (u64, Signature)>,
    e: &mut EncRefSize<'_>,
) -> Result<(), EncodeError> {
    match m {
        L1Map::Large(bt) => ext_bt_refsize(bt, e),
        L1Map::Small(vd) => ext_vd_refsize(vd, e),
    }
}

#[inline(never)]
pub fn l1map_encode_size(
    m: &L1Map<[u8; 20], (u64, Signature)>,
    e: &mut EncSize,
) -> Result<(), EncodeError> {
    match m {
        L1Map::Large(bt) => ext_bt_size(bt, e),
        L1Map::Small(vd) => ext_vd_size(vd, e),
    }
}

#[inline(never)]
pub fn l1map_encode_vec(
    m: &L1Map<[u8; 20], (u64, Signature)>,
    e: &mut EncVec,
) -> Result<(), EncodeError> {
    match m {
        L1Map::Large(bt) => ext_bt_vec(bt, e),
        L1Map::Small(vd) => ext_vd_vec(vd, e),
    }
}

#[inline(never)]
pub fn ext_sig_refsize(s: &SigRef<'_>, e: &mut EncRefSize<'_>) -> Result<(), EncodeError> {
    black_box((s, e));
    black_box(Ok(()))
}

#[inline(never)]
pub fn ext_blk_refsize(b: &BlockStub, e: &mut EncRefSize<'_>) -> Result<(), EncodeError> {
    black_box((b, e));
    black_box(Ok(()))
}

#[inline(never)]
pub fn ext_sig_vec(s: &SigRef<'_>, e: &mut EncVec) -> Result<(), EncodeError> {
    black_box((s, e));
    black_box(Ok(()))
}

#[inline(never)]
pub fn ext_blk_vec(b: &BlockStub, e: &mut EncVec) -> Result<(), EncodeError> {
    black_box((b, e));
    black_box(Ok(()))
}

#[inline(never)]
pub fn ext_sig_size(s: &SigRef<'_>, e: &mut EncSize) -> Result<(), EncodeError> {
    black_box((s, e));
    black_box(Ok(()))
}

#[inline(never)]
pub fn ext_blk_size(b: &BlockStub, e: &mut EncSize) -> Result<(), EncodeError> {
    black_box((b, e));
    black_box(Ok(()))
}

#[inline(never)]
pub fn signed_block_encode_refsize(
    sb: &SignedBlock,
    enc: &mut EncRefSize<'_>,
) -> Result<(), EncodeError> {
    let v = &sb.sig.v;
    let r = sb.sig.r;
    let s = sb.sig.s;
    ext_sig_refsize(&SigRef { r, s, v }, enc)?;
    ext_blk_refsize(&sb.block, enc)?;
    Ok(())
}

#[inline(never)]
pub fn signed_block_encode_vec(sb: &SignedBlock, enc: &mut EncVec) -> Result<(), EncodeError> {
    let v = &sb.sig.v;
    let r = sb.sig.r;
    let s = sb.sig.s;
    ext_sig_vec(&SigRef { r, s, v }, enc)?;
    ext_blk_vec(&sb.block, enc)?;
    Ok(())
}

#[inline(never)]
pub fn signed_block_encode_size(sb: &SignedBlock, enc: &mut EncSize) -> Result<(), EncodeError> {
    let v = &sb.sig.v;
    let r = sb.sig.r;
    let s = sb.sig.s;
    ext_sig_size(&SigRef { r, s, v }, enc)?;
    ext_blk_size(&sb.block, enc)?;
    Ok(())
}
