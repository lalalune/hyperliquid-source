pub mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
    }
    struct Jem;
    #[global_allocator]
    static ALLOC: Jem = Jem;
    // Same alignment policy as RE-006-node115-orderbook-fde-rebuild.
    fn flags(l: Layout) -> i32 {
        if l.align() <= 16 && l.align() <= l.size() {
            0
        } else {
            l.align().trailing_zeros() as i32
        }
    }
    // SAFETY: static archive only. Requires the matching prefixed jemalloc
    // ABI at final link. Tests use the platform allocator instead.
    unsafe impl GlobalAlloc for Jem {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if flags(layout) == 0 {
                _rjem_malloc(layout.size())
            } else {
                _rjem_mallocx(layout.size(), flags(layout))
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
            _rjem_sdallocx(p, layout.size(), flags(layout));
        }
    }
}
use std::hint::black_box;

#[derive(Debug)]
#[repr(u16)]
pub enum L1Err {
    Pad([u128; 6]) = 0,
    Msg1(String) = 1,
    List2(Vec<String>) = 2,
    Dyn3(Box<dyn core::any::Any + Send>) = 3,
    InvalidSz = 0x6a,
    Overflow = 0x6d,
    Act(Act) = 0x78,
    BadMinutes(u64) = 0xd1,
    TooManyTwaps = 0xd2,
    PerpMinNtl(f64) = 0xd5,
    PerpMaxNtl(f64) = 0xd6,
    MinNtl(f64, String) = 0xd7,
    MaxNtl(f64, String) = 0xd8,
    SelOff = 0xdc,
    TwapOff = 0xdd,
    NoDex = 0x156,
    Last = 0x1a1,
}
const _: [(); 0x70] = [(); core::mem::size_of::<Result<(), L1Err>>()];

#[derive(Clone, Copy, Debug)]
pub enum Act { A, B }

pub struct Pair(pub [u64; 4]);
pub struct Book(pub [u64; 0x120 / 8]);
pub struct Twaps(pub [u64; 3]);
#[repr(C)]
pub struct Dex { _p0: [u8; 0x188], pub twaps: Twaps, _p1: [u8; 0x200 - 0x188 - 24] }
pub struct Row { _p: [u8; 0x3c], pub kind: u8 }
#[repr(C)]
pub struct Univ { _p: [u8; 0x1d], pub sz_decimals: u8, _t: [u8; 2] }
#[repr(C)]
pub struct Ctx { _p: [u64; 4], pub px: u64, _q: [u64; 7] }
#[repr(C)]
pub struct PerpDex { pub universe: Vec<Univ>, _p0: [u64; 7], pub pdi: usize, _p1: [u8; 0x148 - 0x58], pub ctxs: Vec<Ctx>, _p2: [u8; 0x510 - 0x160] }


#[repr(C)]
pub struct Twap {
    pub sel: u64,
    _p: [u64; 6],
    pub asset: u64,
    pub sz: u64,
    pub minutes: u64,
    pub buy: bool,
    pub flag: bool,
}

unsafe extern "Rust" {
    #[link_name = "tw_px"]
    fn px_of(ctx: &[u64; 2], asset: u64, books: &Vec<Book>) -> u64;
    #[link_name = "tw_cap"]
    fn max_ntl(dex: &PerpDex, owner: Option<[u8; 20]>, asset: u64, factor: u64) -> u64;
    #[link_name = "tw_name"]
    fn name_of(meta: &Vec<Pair>, asset: u64) -> &str;
}

macro_rules! exchange {
    ($ex:ident, $hi:expr, $m:ident, $spot:ident) => {
        #[repr(C)]
        pub struct $ex {
            pub cell: core::cell::Cell<u64>,
            _p0: [u8; 0x78],
            pub ctx: [u64; 2],
            pub meta: Vec<Pair>,
            _p1: [u8; 0x780 - 0xa8],
            pub max_twaps: u64,
            _p2: [u8; 0x7b8 - 0x788],
            pub k4: bool,
            pub k3: u8,
            _p2b: [u8; 0x1330 - 0x7ba],
            pub perps: Vec<PerpDex>,
            _p3: [u8; 0x456c - $hi - 0x1348],
            pub sel_on: bool,
            pub twap_on: bool,
            _p4: [u8; 0x4630 - 0x456e],
            pub dexes: Vec<Dex>,
            pub books: Vec<Book>,
            _p5: [u8; 0x4858 - 0x4660],
            pub twaps: Twaps,
        }

        pub mod $spot {
            use super::*;
            #[inline(never)]
            pub fn spot_check(ctx: &[u64; 2], user: &[u8; 20], asset: u64, sz: u64, flag: bool, ex: &$ex) -> Result<(), L1Err> {
                if black_box(asset) == 7 { return Err(L1Err::SelOff); }
                black_box((ctx, user, sz, flag, ex)); Ok(())
            }
            #[inline(never)]
            pub fn hip3_check(dex: &PerpDex, mut user: [u8; 20], asset: u64, sz: u64, flag: bool, ex: &$ex) -> Result<(), L1Err> {
                if black_box(asset) == 7 { return Err(L1Err::SelOff); }
                black_box((dex, &mut user, sz, flag, ex)); Ok(())
            }
            #[inline(never)]
            pub fn user_row(ex: &$ex, mut user: [u8; 20]) -> &Row {
                black_box(&mut user); unsafe { &*black_box(ex as *const $ex as *const Row) }
            }
            #[inline(never)]
            pub fn act_check(ex: &$ex) -> Result<(), Act> {
                if black_box(ex as *const _ as usize) == 9 { return Err(Act::B); } Ok(())
            }
        }
        pub mod $m {
            use super::*;
            use $spot::*;
            #[inline(never)]
            pub fn validate(order: &Twap, user: &[u8; 20], ex: &$ex) -> Result<(), L1Err> {
                if !ex.twap_on { return Err(L1Err::TwapOff); }
                if order.minutes < 5 || order.minutes > 10080 { return Err(L1Err::BadMinutes(order.minutes)); }
                let (asset, wsz, buy, flag) = (order.asset, order.sz, order.buy, order.flag);
                let ctx = &ex.ctx;
                let sz = sz_from_wire(wsz, asset, &ex.meta)?;
                spot_check(ctx, user, asset, sz, flag, ex)?;
                let px = unsafe { px_of(ctx, asset, &ex.books) };
                let (n, o) = px.overflowing_mul(sz); if o | (n > u64::MAX / 10) { return Err(L1Err::Overflow); }
                if order.sel != 0x8000000000000001 {
                    if !ex.sel_on { return Err(L1Err::SelOff); }
                    check_sel(order, asset, !buy, px, &ex.meta)?;
                }
                let row = user_row(ex, *user);
                let skip = if row.kind == 4 { ex.k4 } else { u8::from(row.kind < 3) | ex.k3 != 0 };
                if !skip {
                    let mut n = count_a(&ex.twaps, *user);
                    for d in ex.dexes.iter() { n = add(n, count_b(&d.twaps, *user)); }
                    if n >= ex.max_twaps { return Err(L1Err::TooManyTwaps); }
                }
                let ntl = px.checked_mul(sz).ok_or(L1Err::Overflow)?;
                if ntl < 10_000_000_000 {
                    return Err(L1Err::MinNtl(100.0, unsafe { name_of(&ex.meta, asset) }.to_owned()));
                }
                if ntl > 500_000_000_000_000 {
                    return Err(L1Err::MaxNtl(5_000_000.0, unsafe { name_of(&ex.meta, asset) }.to_owned()));
                }
                act_check(ex).map_err(L1Err::Act)
            }

            #[inline(never)]
            pub fn validate_perp(order: &Twap, user: &[u8; 20], ex: &$ex) -> Result<(), L1Err> {
                if !ex.twap_on { return Err(L1Err::TwapOff); }
                if order.minutes < 5 || order.minutes > 10080 { return Err(L1Err::BadMinutes(order.minutes)); }
                let (asset, wsz, buy, flag) = (order.asset, order.sz, order.buy, order.flag);
                let dex = perp_dex(&ex.perps, asset);
                let sz = perp_sz_from_wire(wsz, asset, dex)?;
                hip3_check(dex, *user, asset, sz, flag, ex)?;
                let px = oracle_px(&ex.dexes, dex, asset);
                let (n, o) = px.overflowing_mul(sz); if o | (n > u64::MAX / 10) { return Err(L1Err::Overflow); }
                if order.sel != 0x8000000000000001 {
                    if !ex.sel_on { return Err(L1Err::SelOff); }
                    check_sel_perp(order, asset, !buy, px, dex)?;
                }
                let row = user_row(ex, *user);
                let skip = if row.kind == 4 { ex.k4 } else { u8::from(row.kind < 3) | ex.k3 != 0 };
                if !skip {
                    let mut n = count_a(&ex.twaps, *user);
                    for d in ex.dexes.iter() { n = add(n, count_b(&d.twaps, *user)); }
                    if n >= ex.max_twaps { return Err(L1Err::TooManyTwaps); }
                }
                let ntl = px.checked_mul(sz).ok_or(L1Err::Overflow)?;
                if ntl < 100_000_000 { return Err(L1Err::PerpMinNtl(100.0)); }
                let max = unsafe { max_ntl(dex, None, asset, 10) };
                if ntl > max { return Err(L1Err::PerpMaxNtl(max as f64 / 1_000_000.0)); }
                act_check(ex).map_err(L1Err::Act)
            }
        }
    };
}
exchange!(ExL, 0, mx_l, spot_l);
exchange!(ExM, 0xb70, mx_m, spot_m);

pub mod m_sz_from_wire { use super::*;
#[inline(never)]
pub fn sz_from_wire(sz: u64, asset: u64, meta: &Vec<Pair>) -> Result<u64, L1Err> {
    if black_box(sz) == 3 { return Err(L1Err::Overflow); }
    black_box((asset, meta)); Ok(sz)
}
}
pub use m_sz_from_wire::*;

pub mod m_check_sel { use super::*;
#[inline(never)]
pub fn check_sel(order: &Twap, asset: u64, b: bool, px: u64, meta: &Vec<Pair>) -> Result<(u64, u64, bool), L1Err> {
    if black_box(asset) == 5 { return Err(L1Err::SelOff); }
    black_box((order, b, px, meta)); Ok(black_box((1, 2, true)))
}
}
pub use m_check_sel::*;

pub mod m_count_a { use super::*;
#[inline(never)]
pub fn count_a(t: &Twaps, mut user: [u8; 20]) -> u64 { black_box(&mut user); black_box(t); if black_box(0) == 1 { panic!() } black_box(3) }
}
pub use m_count_a::*;
pub mod m_count_b { use super::*;
#[inline(never)]
pub fn count_b(t: &Twaps, mut user: [u8; 20]) -> u64 { black_box(&mut user); black_box(t); if black_box(0) == 1 { panic!() } black_box(4) }
}
pub use m_count_b::*;

pub fn add(a: u64, b: u64) -> u64 {
    let (x, o) = a.overflowing_add(b);
    if o { a.saturating_add(b) } else { x }
}

pub mod m_perp_dex { use super::*;
pub fn perp_dex(perps: &[PerpDex], asset: u64) -> &PerpDex {
    perps.get((asset / 10_000) as usize).ok_or(L1Err::NoDex).unwrap()
}
}
pub use m_perp_dex::*;
pub mod m_perp_sz { use super::*;
#[inline(always)]
pub fn perp_sz_from_wire(wire_sz: u64, asset: u64, meta: &PerpDex) -> Result<u64, L1Err> {
    let pdi = (asset / 10_000) as usize;
    let info = if pdi == meta.pdi { meta.universe.get((asset % 10_000) as usize) } else { None }.unwrap();
    let Some(scale) = 8u8.checked_sub(info.sz_decimals).and_then(|d| 10u64.checked_pow(u32::from(d))) else {
        return Err(L1Err::InvalidSz);
    };
    let rem = wire_sz % scale;
    let q = wire_sz / scale;
    if rem != 0 { return Err(L1Err::InvalidSz); }
    Ok(q)
}
}
pub use m_perp_sz::*;
pub mod m_oracle { use super::*;
pub fn oracle_px(dexes: &[Dex], dex: &PerpDex, asset: u64) -> u64 {
    let _ = dexes.get((asset / 10_000) as usize).ok_or(L1Err::NoDex).unwrap();
    dex.ctxs[(asset % 10_000) as usize].px
}
}
pub use m_oracle::*;
pub mod m_check_sel_perp { use super::*;
#[inline(never)]
pub fn check_sel_perp(order: &Twap, asset: u64, b: bool, px: u64, dex: &PerpDex) -> Result<(u64, u64, bool), L1Err> {
    if black_box(asset) == 5 { return Err(L1Err::SelOff); }
    black_box((order, b, px, dex)); Ok(black_box((1, 2, true)))
}
}
pub use m_check_sel_perp::*;
