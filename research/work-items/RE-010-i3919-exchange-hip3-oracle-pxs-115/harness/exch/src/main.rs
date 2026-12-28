#![forbid(unsafe_code)]
#![allow(dead_code)]

use base_l1map::L1Map;
use ext::{decimal_from_f64, Clearinghouses, L1Error, Pdi, PerpDex, Time};
use rust_decimal::Decimal;
use std::cell::Cell;
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};

#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

static SINK: AtomicUsize = AtomicUsize::new(0);

macro_rules! fill10 {
    ($x:ident) => {
        black_box($x);
        black_box($x);
        black_box($x);
        black_box($x);
        black_box($x);
        black_box($x);
        black_box($x);
        black_box($x);
        black_box($x);
        black_box($x);
    };
}
macro_rules! fill100 {
    ($x:ident) => {
        fill10!($x);
        fill10!($x);
        fill10!($x);
        fill10!($x);
        fill10!($x);
        fill10!($x);
        fill10!($x);
        fill10!($x);
        fill10!($x);
        fill10!($x);
    };
}
macro_rules! fill1000 {
    ($x:ident) => {
        fill100!($x);
        fill100!($x);
        fill100!($x);
        fill100!($x);
        fill100!($x);
        fill100!($x);
        fill100!($x);
        fill100!($x);
        fill100!($x);
        fill100!($x);
    };
}

pub struct SimAux;

#[repr(C)]
pub struct LiveAux(pub [u8; 0xb70]);

#[repr(C)]
pub struct Exchange<A> {
    pub pad0: [u8; 0x60],
    pub time: Time,
    pub pad1: [u8; 0x7a0 - 0x6c],
    pub usdt_usdc_px: f64,
    pub pad2: [u8; 0x7c0 - 0x7a8],
    pub aux: A,
    pub perp_dexs: Clearinghouses,
    pub _interior_mut: Cell<u8>,
}

const _: () = assert!(core::mem::offset_of!(Exchange<SimAux>, time) == 0x60);
const _: () = assert!(core::mem::offset_of!(Exchange<SimAux>, usdt_usdc_px) == 0x7a0);
const _: () = assert!(core::mem::offset_of!(Exchange<SimAux>, perp_dexs) == 0x7c0);
const _: () = assert!(core::mem::offset_of!(Exchange<LiveAux>, time) == 0x60);
const _: () = assert!(core::mem::offset_of!(Exchange<LiveAux>, usdt_usdc_px) == 0x7a0);
const _: () = assert!(core::mem::offset_of!(Exchange<LiveAux>, perp_dexs) == 0x1330);

#[derive(Clone, Copy)]
pub struct Updater([u8; 21]);

pub struct Plan {
    pub data: [u64; 13],
}

const _: () = assert!(core::mem::size_of::<Result<Plan, L1Error>>() == 0x70);

pub mod apply {
    use super::*;

    #[inline(never)]
    pub fn weight() {
        let x = black_box(1usize);
        fill1000!(x);
    }

    impl<A> Exchange<A> {
        #[inline(never)]
        pub fn apply_oracle_update(
            &self,
            flag: bool,
            mut oracle_pxs: L1Map<usize, Decimal>,
            mut updater: Option<Updater>,
            mut fallback_pxs: L1Map<usize, Decimal>,
            dex: &PerpDex,
        ) -> Result<Plan, L1Error> {
            if black_box(false) {
                panic!("stand-in");
            }
            SINK.store(std::ptr::from_ref(&oracle_pxs) as usize, Ordering::Relaxed);
            SINK.store(std::ptr::from_ref(&updater) as usize, Ordering::Relaxed);
            SINK.store(
                std::ptr::from_ref(&fallback_pxs) as usize,
                Ordering::Relaxed,
            );
            oracle_pxs.insert(black_box(0), black_box(Decimal::ZERO));
            fallback_pxs.insert(black_box(0), black_box(Decimal::ZERO));
            updater = black_box(updater);
            black_box((self, flag, oracle_pxs, updater, fallback_pxs, dex));
            Err(black_box(L1Error::UnknownDex))
        }
    }
}

pub mod drop_users {
    use super::*;

    #[inline(never)]
    pub fn weight() {
        let x = black_box(2usize);
        fill1000!(x);
    }

    #[inline(never)]
    pub fn consume_map(m: L1Map<usize, Decimal>) {
        for (k, v) in m {
            black_box((k, v));
        }
    }

    #[inline(never)]
    pub fn drop_err(e: L1Error) {
        black_box(e);
    }

    #[inline(never)]
    pub fn drop_map(m: L1Map<usize, Decimal>) {
        black_box(m);
    }
}

impl<A> Exchange<A> {
    #[inline(never)]
    fn update_hip3_oracle_pxs(
        &self,
        updater: &Updater,
        pdi: Pdi,
        oracle_pxs: L1Map<usize, Decimal>,
    ) -> Result<Plan, L1Error> {
        let dex = self.perp_dexs.get(pdi);
        let main_dex = self.perp_dexs.get(Pdi(0));
        let mut fallback_pxs: L1Map<usize, Decimal> = L1Map::new();
        let time = self.time;
        dex.check_hip3()?;
        let usdt_usdc_px = self.usdt_usdc_px;
        for i in 0..dex.meta.universe.len() {
            let asset = dex.meta.pdi.perp(i);
            let Some(main_asset) = dex.main_asset(asset) else {
                continue;
            };
            let Some(raw_px) = main_dex.oracle.px_fresh(main_asset, &time, false) else {
                continue;
            };
            let mult = main_dex.meta.px_mult_from_px(main_asset, usdt_usdc_px);
            let raw = ((raw_px.get() as f64) * mult).round();
            let clamped = raw.max(0.0);
            let bounded = if !clamped.is_finite() {
                0.0
            } else if clamped > u64::MAX as f64 {
                u64::MAX as f64
            } else {
                clamped
            };
            let scaled_px = (bounded as u64).max(1);
            let px_f64 = main_dex.meta.px_to_f64(main_asset, scaled_px);
            match decimal_from_f64(px_f64) {
                Ok(dec) => {
                    fallback_pxs.insert(asset, dec);
                }
                Err(e) => {
                    drop(e);
                }
            }
        }
        self.apply_oracle_update(false, oracle_pxs, Some(*updater), fallback_pxs, dex)
    }
}

fn get<T>(x: usize) -> T {
    let mut v: Vec<T> = black_box(Vec::new());
    v.swap_remove(x)
}

fn main() {
    let n = std::env::args().count();
    if n > 1 {
        let es: Vec<Exchange<SimAux>> = get(n);
        let el: Vec<Exchange<LiveAux>> = get(n);
        let pdi = Pdi(black_box(n));
        let _ = black_box(es[0].update_hip3_oracle_pxs(&get(n), pdi, get(n)));
        let _ = black_box(el[0].update_hip3_oracle_pxs(&get(n), pdi, get(n)));
        let _ = black_box(es[0].apply_oracle_update(
            black_box(true),
            get(n),
            get(n),
            get(n),
            es[0].perp_dexs.get(pdi),
        ));
        let _ = black_box(el[0].apply_oracle_update(
            black_box(true),
            get(n),
            get(n),
            get(n),
            el[0].perp_dexs.get(pdi),
        ));
        drop_users::consume_map(get(n));
        drop_users::drop_err(get(n));
        drop_users::drop_map(get(n));
        black_box(ext::drop_error_helper(black_box(Err(L1Error::UnknownDex))));
        black_box((apply::weight as fn(), drop_users::weight as fn()));
    }
}
