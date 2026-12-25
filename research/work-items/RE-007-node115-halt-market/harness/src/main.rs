//! Independent model of the node #115 halt of one perpetual market. Compiled, never run.
//! Field names are inferred from layouts and call order. Callees are opaque placeholders.
#![allow(dead_code)]
use core::hint::black_box;
use rows::*;
use std::sync::LazyLock;

/// Item of the vector settled in the second phase (0x278 B).
/// Half of a settled item (0x120 B) with its two optional lists of 32-byte rows.
#[repr(C)]
pub struct Half {
    _p0: [u64; 6],
    pub inner: Inner,
    _p1: [u64; 9],
    pub rows: Option<Vec<[u64; 4]>>,
    _p2: [u64; 10],
}
#[repr(u32)]
pub enum Inner {
    A([u32; 9], Rows) = 0,
    B([u32; 9], Rows) = 1,
    Empty = 2,
}
pub enum Rows {
    First,
    List(Vec<[u64; 4]>),
    Second,
}
#[repr(C)]
pub struct Position(pub Half, pub Half, pub [u64; 7]);
const _: [(); 0x278] = [(); size_of::<Position>()];

/// Opaque callees: only signatures and the ability to unwind are modelled.
pub mod callee {
    use super::*;

    unsafe extern "Rust" {
        #[link_name = "ob_dex_positions_m"]
        pub safe fn positions(meta: &MetaDex, asset: usize, ex: &Ex) -> Vec<Position>;
    }

    #[inline(never)]
    pub fn tx_hash(chain: Chain, height: u64, ctx: u64, i: u32) -> [u8; 32] {
        if black_box(ctx) == 0xff {
            panic!("tx_hash")
        }
        black_box((chain, height, i));
        black_box([1; 32])
    }

    #[inline(never)]
    pub fn cancel_book(b: &Book, ex: &Ex, ev: &mut Vec<Event>) {
        if black_box(1) == 0xff {
            panic!("cancel_book")
        }
        black_box((b, ex, ev));
    }

    #[inline(never)]
    pub fn cancel_triggers(t: &Triggers, asset: usize, ex: &Ex, ev: &mut Vec<Event>) {
        if black_box(asset) == 0xff {
            panic!("cancel_triggers")
        }
        black_box((t, ex, ev));
    }

    #[inline(never)]
    pub fn flush(ev: Vec<Event>, dex: usize, ex: &Ex) {
        if black_box(dex) == 0xff {
            panic!("flush")
        }
        black_box((ev, ex));
    }

    #[inline(never)]
    pub fn settle(m: &MetaDex, p: &[Position], o: &Origin, x: Option<&u32>, k: u32, ev: &mut Vec<Event>) {
        if black_box(k) == 0xff {
            panic!("settle")
        }
        black_box((m, p, o, x, ev));
    }
}

/// `l1/src/dex_registry/clearinghouses.rs:17:33`
#[inline]
pub fn meta(ex: &Ex, asset: usize) -> &MetaDex {
    ex.metas.get(asset / 10_000).ok_or(L1Err::UnknownPdi).unwrap()
}

#[inline]
pub fn meta_mut(ex: &mut Ex, asset: usize) -> &mut MetaDex {
    ex.metas.get_mut(asset / 10_000).ok_or(L1Err::UnknownPdi).unwrap()
}

/// Hash of the current transaction, or zeros outside of one. The chain byte is an argument: read inside
/// the test, it would lie before the range of the call in the exception table.
fn hash(ctx: &Context, chain: Chain) -> [u8; 32] {
    match ctx.index {
        Some(index) => callee::tx_hash(chain, ctx.height, index, 0),
        None => [0; 32],
    }
}

/// The build mode of the node (0x64f01c0), with a stand-in initializer.
static BUILD_MODE: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([1, 2, 3]));

fn settle_positions(ex: &Ex, asset: usize) {
    let meta = meta(ex, asset);
    let positions = callee::positions(meta, asset, ex);
    let mut pending: Vec<Event> = Vec::new();
    let h = hash(&ex.ctx, ex.chain);
    callee::settle(meta, &positions, &Origin::Tx(h), None, 0x30003, &mut pending);
    callee::flush(pending, asset / 10_000, ex);
}

#[inline(never)]
pub fn halt_market(ex: &mut Ex, asset: usize) {
    let meta = meta_mut(ex, asset);
    if meta.halted.contains(&asset) {
        LazyLock::force(&BUILD_MODE);
        return;
    }
    meta.halted.insert(asset);

    let dex = ex.dex(asset);
    let triggers = &dex.triggers;
    let mut pending: Vec<Event> = Vec::new();
    let book = dex.books.get(asset % 10_000).unwrap();
    callee::cancel_book(book, ex, &mut pending);
    callee::cancel_triggers(triggers, asset, ex, &mut pending);
    callee::flush(pending, asset / 10_000, ex);
    LazyLock::force(&BUILD_MODE);

    settle_positions(ex, asset);
    LazyLock::force(&BUILD_MODE);
}

/// Second user of the drop glue.
#[inline(never)]
pub fn discard(p: Vec<Position>) {
    drop(black_box(p));
}

/// More users of the item's drop glue, which the node calls from many places.
#[inline(never)]
pub fn discard_one(p: &mut core::mem::ManuallyDrop<Position>, q: &mut Option<Box<Position>>) {
    unsafe { core::mem::ManuallyDrop::drop(p) };
    black_box(());
    *q = None;
}

/// Build device: a private weight that keeps the unit of `btree::map::entry` apart from this module.
pub struct Mark(u64);
pub trait Weight {
    fn weigh(&mut self);
}
macro_rules! rep {
    ($($t:tt)*) => { $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* };
}
impl Weight for std::collections::btree_map::VacantEntry<'static, Mark, Mark> {
    #[inline(never)]
    fn weigh(&mut self) {
        let x = black_box(1u64);
        rep! { rep! { rep! { rep! { black_box(x); } } } }
    }
}

fn main() {
    black_box(<std::collections::btree_map::VacantEntry<'static, Mark, Mark> as Weight>::weigh as fn(_));
    black_box(base::keep as fn());
    black_box(rows::discard as fn(_));
    black_box(discard as fn(_));
    black_box(discard_one as fn(_, _));
    black_box(halt_market as fn(_, _));
}
