#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Clean-room Rust reconstruction of the 6 node #115 `l1/src/utils.rs` MessagePack
//! hashing functions (`rmp_blake3` at L28:43 and `rmp_keccak` at L19:42).
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::hint::black_box;

use serde::Serialize;
use tiny_keccak::{Hasher as _, Keccak};

#[derive(Serialize)]
pub struct HashRecord {
    pub a: u64,
    pub b: u64,
    pub c: String,
    pub d: Vec<u64>,
    pub e: [u8; 20],
}

#[derive(Serialize)]
pub struct HashVecItem {
    pub a: u64,
    pub b: u64,
    pub c: String,
    pub d: [u8; 20],
    pub e: Option<u64>,
    pub f: bool,
}

#[inline(never)]
fn encode_named_outline<T: Serialize>(
    buf: &mut Vec<u8>,
    val: &T,
) -> Result<(), rmp_serde::encode::Error> {
    rmp_serde::encode::write_named(buf, val)
}

#[inline(always)]
fn to_vec_named_outline<T: Serialize>(val: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    let mut buf = Vec::new();
    encode_named_outline(&mut buf, val)?;
    Ok(buf)
}

#[inline(never)]
fn serialize_slice_outline(
    slice: &[HashVecItem],
    se: &mut rmp_serde::Serializer<
        &mut Vec<u8>,
        rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>,
    >,
) -> Result<(), rmp_serde::encode::Error> {
    slice.serialize(se)
}

#[inline(always)]
fn to_vec_named_slice_outline(val: &Vec<HashVecItem>) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    let mut buf = Vec::new();
    let mut se = rmp_serde::Serializer::new(&mut buf).with_struct_map();
    serialize_slice_outline(val.as_slice(), &mut se)?;
    Ok(buf)
}

#[inline(always)]
fn keccak256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut hasher = Keccak::v256();
    hasher.update(bytes);
    hasher.finalize(&mut out);
    out
}

fn blake3_bytes(bytes: &[u8]) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(bytes);
    hasher.finalize()
}

/// Reconstructs `l1/src/utils.rs:28:43` (`0x38d2920`, `0x38d2b00`, 2 x 472 B).
#[inline(never)]
pub fn i3914_rmp_blake3(val: &HashRecord) -> blake3::Hash {
    let bytes = to_vec_named_outline(val).unwrap();
    blake3_bytes(&bytes)
}

/// Reconstructs `l1/src/utils.rs:19:42` (`0x38d2ce0`, `0x38d2ef0`, `0x38d3100`, 3 x 517 B).
#[inline(never)]
pub fn i3914_rmp_keccak(val: &HashRecord) -> [u8; 32] {
    let bytes = to_vec_named_outline(val).unwrap();
    keccak256_bytes(&bytes)
}

/// Reconstructs `l1/src/utils.rs:19:42` `&Vec<T>` inlined-serializer copy (`0x4e36af0`, 545 B).
#[inline(never)]
pub fn i3914_rmp_keccak_vec(val: &Vec<HashVecItem>) -> [u8; 32] {
    let bytes = to_vec_named_slice_outline(val).unwrap();
    keccak256_bytes(&bytes)
}

fn main() {
    let rec = HashRecord {
        a: black_box(1),
        b: 2,
        c: String::new(),
        d: Vec::new(),
        e: [0; 20],
    };
    let items = vec![HashVecItem {
        a: black_box(1),
        b: 2,
        c: String::new(),
        d: [0; 20],
        e: Some(3),
        f: true,
    }];
    black_box(i3914_rmp_blake3(black_box(&rec)));
    black_box(i3914_rmp_keccak(black_box(&rec)));
    black_box(i3914_rmp_keccak_vec(black_box(&items)));

    let f_b3: fn(&HashRecord) -> blake3::Hash = i3914_rmp_blake3;
    let f_kec: fn(&HashRecord) -> [u8; 32] = i3914_rmp_keccak;
    let f_kec_vec: fn(&Vec<HashVecItem>) -> [u8; 32] = i3914_rmp_keccak_vec;
    black_box((f_b3, f_kec, f_kec_vec));
}
