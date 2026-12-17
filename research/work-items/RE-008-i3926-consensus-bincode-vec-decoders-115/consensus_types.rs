#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Independent clean-room consensus vector element layouts for Linux x86-64 node #115.
//!
//! Instantiating `Vec::push` in this upstream rlib models cross-crate `RawVec::grow_one`
//! sharing (external `GOTPCREL` call boundary observed in node #115).

use std::hint::black_box;
use std::sync::Arc;

/// 96-byte QC signature row layout: `(Validator [u8; 20], Signature 72 B)` (align 8).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QcSigRow(pub [u64; 12]);

/// 104-byte TC signature row layout: `(Validator [u8; 20], (Round u64, Signature 72 B))` (align 8).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcSigRow(pub [u64; 13]);

/// Consensus block payload behind `Arc<BlockPayload>` in `Vec<Arc<Block>>` responses.
#[derive(Debug, PartialEq, Eq)]
pub struct BlockPayload(pub Vec<u8>);

const _: () = assert!(core::mem::size_of::<[u8; 32]>() == 32);
const _: () = assert!(core::mem::align_of::<[u8; 32]>() == 1);
const _: () = assert!(core::mem::size_of::<([u8; 32], Arc<Vec<u8>>)>() == 40);
const _: () = assert!(core::mem::size_of::<Arc<BlockPayload>>() == 8);
const _: () = assert!(core::mem::size_of::<TcSigRow>() == 104);
const _: () = assert!(core::mem::size_of::<QcSigRow>() == 96);

#[inline(never)]
pub fn force_grow_instances() {
    macro_rules! push_forget {
        ($ty:ty, $val:expr) => {{
            let mut v: Vec<$ty> = black_box(Vec::new());
            v.push(black_box($val));
            core::mem::forget(v);
        }};
    }
    push_forget!([u8; 32], [0u8; 32]);
    push_forget!(([u8; 32], Arc<Vec<u8>>), ([0u8; 32], Arc::new(Vec::new())));
    push_forget!(Arc<BlockPayload>, Arc::new(BlockPayload(Vec::new())));
    push_forget!(TcSigRow, TcSigRow([0; 13]));
    push_forget!(QcSigRow, QcSigRow([0; 12]));
}
