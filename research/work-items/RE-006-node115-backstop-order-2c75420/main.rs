//! Clean-room rebuild of the node #115 backstop liquidator order function 0x2c75420 and its
//! twins 0x560b5f0 (same exchange layout) and 0x560b7f0 (aux state at +0x4648, not +0x3ad8).
//! Semantics: research/work-items/RE-010-node115-backstop-order. Nothing built here is run:
//! record.py links with `-Clinker=true` and reads the post-LTO object.
#![allow(dead_code)]
use indexmap::IndexMap;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::hint::black_box;
use std::num::NonZeroU64;

/// Spot metadata passed by reference to the pair and lot helpers (+0x90, 128 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SpotMeta([u64; 16]);

/// Passed to the pair price 0x3c11570 (+0x3ad8 or +0x4648, 32 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AuxState([u64; 4]);

/// +0x670: passed to 0x3695f00 and copied into the order context. The order function
/// 0x276e8c0 tests its first word against 1.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OrderHead {
    pub tag: u64,
    pub value: f64,
}

/// Value of the bounds table (`BackstopLiquidatorTokenParams`): 48-byte buckets with the key at
/// +0x28; the bounds are read at +0x10 + 8 * !sell.
#[repr(C)]
pub struct Bounds {
    pub head: [u64; 2],
    /// `[min_px, max_px]`; zero (None) means no bound.
    pub px: [Option<NonZeroU64>; 2],
}

/// 24-byte result of 0x3695f00: the pair and the limit price.
#[repr(C)]
pub struct PairQuote {
    pub pair: u64,
    pub px: Option<NonZeroU64>,
    pub extra: u64,
}

#[repr(C)]
pub struct Exchange<const PAD: usize> {
    pub prefix: [u8; 0x80],
    pub pair_px: [u8; 0x10],
    pub spot_meta: SpotMeta,
    pub mid1: [u8; 0x560],
    pub head: OrderHead,
    pub bounds: IndexMap<u64, Bounds>,
    pub mid2: [u8; PAD],
    pub aux: AuxState,
}

#[repr(C)]
pub struct OrderCtx {
    pub tag: u64,
    pub value: f64,
    pub interval_s: f64,
    pub user: [u8; 20],
}

pub struct OrderArgs<'a, const PAD: usize> {
    pub pair: u64,
    pub sell: bool,
    pub limit_px: NonZeroU64,
    pub size: u64,
    pub flag: bool,
    pub ex: &'a mut Exchange<PAD>,
}

// Stand-ins for the GOT-called helpers of the target (6-byte `call [rip+...]`).
unsafe extern "Rust" {
    fn ext_3695f00(head: &OrderHead, token: u64, sell: bool, spot_meta: &SpotMeta, slippage: f64) -> PairQuote;
    fn ext_3c11570(pair_px: &[u8; 0x10], pair: u64, aux: &AuxState) -> NonZeroU64;
    fn ext_434f580(amount: NonZeroU64, token: u64, spot_meta: &SpotMeta) -> u64;
}

/// Stand-in for the order function 0x276e8c0 (direct call, two pointer arguments).
#[inline(never)]
pub fn place_order<const PAD: usize>(mut ctx: OrderCtx, mut args: OrderArgs<'_, PAD>) {
    black_box(&mut ctx);
    args.ex.head.tag = black_box(args.ex.head.tag ^ PAD as u64 ^ args.pair ^ args.size);
    black_box(&mut args);
}

/// Keeps the IndexMap helpers (hash 0x47172c0, core lookup 0x3ed2a10) shared and out of line.
#[inline(never)]
fn keep_map_helpers(m: &mut IndexMap<u64, Bounds>, k: u64, s: &RandomState) -> u64 {
    let a = black_box(m.swap_remove(&k)).is_some() as u64;
    let b = black_box(m.shift_remove(&black_box(k + 1))).is_some() as u64;
    let c = black_box(m.swap_remove_full(&black_box(k + 2))).is_some() as u64;
    let d = black_box(m.entry(black_box(k + 3))).index() as u64;
    let e = black_box(s.hash_one(k));
    let f = black_box(s.hash_one(black_box(k + 1)));
    let g = black_box(s.hash_one(black_box(k + 2)));
    a ^ b ^ c ^ d ^ e ^ f ^ g
}

/// 0x2c75420: price and size of the backstop liquidator's spot order.
#[inline(never)]
pub fn backstop_order<const PAD: usize>(
    ex: &mut Exchange<PAD>,
    token: u64,
    sell: bool,
    amount: Option<NonZeroU64>,
    interval_s: f64,
) {
    let Some(amount) = amount else {
        return;
    };
    let spot_meta = &ex.spot_meta;
    let slippage = if sell { 0.01 } else { 0.005 };
    let PairQuote { pair, px, .. } = unsafe { ext_3695f00(&ex.head, token, sell, spot_meta, slippage) };
    let Some(mut limit_px) = px else {
        return;
    };
    if let Some(bounds) = ex.bounds.get(&{ token }) {
        if let Some(bound) = bounds.px[(!sell) as usize] {
            // A sell is at least min_px, a buy at most max_px.
            limit_px = if (limit_px < bound) == sell { bound } else { limit_px };
        }
    }
    let pair_px = unsafe { ext_3c11570(&ex.pair_px, pair, &ex.aux) };
    let cap = 50_000_000_000_000u64 / pair_px.get();
    let lots = unsafe { ext_434f580(amount, token, spot_meta) };
    let size = cap.min(lots);
    if sell && size == 0 {
        return;
    }
    place_order(
        OrderCtx {
            tag: ex.head.tag,
            value: ex.head.value,
            interval_s,
            user: [0xbb; 20],
        },
        OrderArgs {
            pair,
            sell,
            limit_px,
            size,
            flag: false,
            ex,
        },
    );
}

fn exchange<const PAD: usize>() -> Box<Exchange<PAD>> {
    Box::new(Exchange::<PAD> {
        prefix: [0; 0x80],
        pair_px: [0; 0x10],
        spot_meta: SpotMeta([0; 16]),
        mid1: [0; 0x560],
        head: OrderHead { tag: 0, value: 0.0 },
        bounds: IndexMap::new(),
        mid2: [0; PAD],
        aux: AuxState([0; 4]),
    })
}

/// 0x3ad8 - 0x6c8: the layout of 0x2c75420 and 0x560b5f0.
const PAD_3AD8: usize = 0x3ad8 - 0x6c8;
/// 0x4648 - 0x6c8: the layout of 0x560b7f0.
const PAD_4648: usize = 0x4648 - 0x6c8;

fn main() {
    let mut a = exchange::<PAD_3AD8>();
    let mut b = exchange::<PAD_4648>();
    a.bounds.insert(black_box(1), Bounds { head: [0; 2], px: [None, None] });
    let rs = RandomState::new();
    let _ = black_box(keep_map_helpers(&mut a.bounds, black_box(1), &rs));
    let amount = black_box(NonZeroU64::new(1));
    backstop_order(&mut a, black_box(1), black_box(true), amount, black_box(1.0));
    backstop_order(&mut b, black_box(1), black_box(true), amount, black_box(1.0));
    let fa: fn(&mut Exchange<PAD_3AD8>, u64, bool, Option<NonZeroU64>, f64) = backstop_order;
    let fb: fn(&mut Exchange<PAD_4648>, u64, bool, Option<NonZeroU64>, f64) = backstop_order;
    black_box((fa, fb));
}
