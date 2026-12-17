//! Independently authored Rust reconstruction of node #115 `orderbook`
//! `Books::spot_user_order_ntl` (`0x556c5e0` NoopAux, `0x556c780` LiveAux; 2 x 404 B).
//!
//! Target: Linux x86-64 hl-node #115
//! SHA-256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
//! Compiler: rustc +1.95.0 --edition=2021 -C opt-level=3 -C overflow-checks=yes -C lto=thin -C save-temps
//! Pure `std`, `#![forbid(unsafe_code)]`, 0 external dependencies.

#![forbid(unsafe_code)]
#![allow(dead_code)]

use core::hint::black_box;
use core::num::NonZeroU64;
use ob_i3915_stubs::UserError;

#[repr(C)]
pub struct BucketEntry24 {
    pub hash: u64,
    pub key: u64,
    pub val: usize,
}

#[repr(C)]
pub struct BookOrderFull {
    pub prev_key: Option<usize>,
    pub next_key: Option<usize>,
    _pad0: [u8; 0x90],
    pub limit_px: u64,
    _pad1: [u8; 0x28],
    pub resting_sz: u64,
    pub orig_sz: u64,
    pub oid: u64,
    pub user: [u8; 20],
    _pad2: [u8; 4],
}
const _: [(); 0x110] = [(); core::mem::size_of::<BookOrderFull>()];

#[repr(C)]
pub struct BookSlabSafe {
    pub buckets: Vec<BucketEntry24>,
    _pad0: [u8; 0x80 - 0x18],
    pub slab: Vec<Option<BookOrderFull>>,
    _pad1: [u8; 0x120 - 0x98],
}
const _: [(); 0x120] = [(); core::mem::size_of::<BookSlabSafe>()];

#[repr(C)]
pub struct ExchangeSpotNoopAux {
    _pad0: [u8; 0x3ad8],
    pub spot_books: Vec<BookSlabSafe>,
}

#[repr(C)]
pub struct ExchangeSpotLiveAux {
    _pad0: [u8; 0x4648],
    pub spot_books: Vec<BookSlabSafe>,
}

pub enum IndexLookup {
    Absent,
    Found(usize),
    Other,
}

#[inline(never)]
fn local_oid_get_index(book: *const (), oid: *const u64) -> IndexLookup {
    black_box((book, oid));
    black_box(IndexLookup::Found(0))
}

#[inline(never)]
fn local_compute_spot_ntl(
    flag: u32,
    asset: usize,
    px: u64,
    sz: u64,
    exch: *const (),
) -> Result<NonZeroU64, UserError> {
    black_box((flag, asset, px, sz, exch));
    black_box(Ok(NonZeroU64::new(1).unwrap()))
}

#[inline(never)]
fn ob_books_spot_user_order_noop(
    exch: &ExchangeSpotNoopAux,
    flag: u32,
    asset: usize,
    user: &[u8; 20],
    oid: &u64,
) -> Option<NonZeroU64> {
    let book = &exch.spot_books[asset];
    let IndexLookup::Found(idx) = local_oid_get_index((book as *const BookSlabSafe).cast(), oid)
    else {
        return None;
    };
    let key = book.buckets[idx].val;
    let order = book.slab.get(key)?.as_ref()?;
    if &order.user != user {
        return None;
    }
    match local_compute_spot_ntl(
        flag,
        asset,
        order.limit_px,
        order.resting_sz,
        (exch as *const ExchangeSpotNoopAux).cast(),
    ) {
        Ok(v) => Some(v),
        Err(e) => {
            drop(e);
            None
        }
    }
}

#[inline(never)]
fn ob_books_spot_user_order_live(
    exch: &ExchangeSpotLiveAux,
    flag: u32,
    asset: usize,
    user: &[u8; 20],
    oid: &u64,
) -> Option<NonZeroU64> {
    let book = &exch.spot_books[asset];
    let IndexLookup::Found(idx) = local_oid_get_index((book as *const BookSlabSafe).cast(), oid)
    else {
        return None;
    };
    let key = book.buckets[idx].val;
    let order = book.slab.get(key)?.as_ref()?;
    if &order.user != user {
        return None;
    }
    match local_compute_spot_ntl(
        flag,
        asset,
        order.limit_px,
        order.resting_sz,
        (exch as *const ExchangeSpotLiveAux).cast(),
    ) {
        Ok(v) => Some(v),
        Err(e) => {
            drop(e);
            None
        }
    }
}

fn main() {
    if black_box(false) {
        let ex_noop = ExchangeSpotNoopAux {
            _pad0: [0; 0x3ad8],
            spot_books: Vec::new(),
        };
        let _ = black_box(ob_books_spot_user_order_noop(
            black_box(&ex_noop),
            black_box(0),
            black_box(0),
            black_box(&[0; 20]),
            black_box(&0),
        ));
        let ex_live = ExchangeSpotLiveAux {
            _pad0: [0; 0x4648],
            spot_books: Vec::new(),
        };
        let _ = black_box(ob_books_spot_user_order_live(
            black_box(&ex_live),
            black_box(0),
            black_box(0),
            black_box(&[0; 20]),
            black_box(&0),
        ));
    }
}
