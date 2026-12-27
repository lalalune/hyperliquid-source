// SPDX-License-Identifier: MIT
// Clean-room stand-in types and opaque callee shims for the node #115
// orderbook OrderPriceShape twins (`0x5a21510`, `0x5a21ed0`).
#![forbid(unsafe_code)]
#![allow(dead_code)]

use core::hint::black_box;
use core::num::NonZeroU64;

pub type User = [u8; 20];

#[derive(Copy, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum Side {
    Bid = 0,
    Ask = 1,
}

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
pub struct DateTriple(pub i32, pub u32, pub u32);

#[repr(C)]
pub struct OracleRow {
    pub head: [u64; 4],
    pub mark_px: NonZeroU64,
    pub tail: [u64; 7],
}

#[repr(C)]
pub struct Clearinghouse {
    pub pad0: [u8; 0x148],
    pub oracle_pxs: Vec<OracleRow>,
    pub pad1: [u8; 0x510 - 0x160],
}

#[repr(C)]
pub struct PerpDex([u64; 64]);

#[derive(Debug)]
pub enum BookErr {
    Str(String, u64),
    None,
    MinTradeNtl(f64),
}

// Stand-in 418-variant error enum matching the #115 discriminant tags used by
// OrderPriceShape (`0x63`, `0x6c`, `0x6d`, `0x78`, `0xc8`, `0xde`, `0x156`,
// `0x19c`) and 16-byte-aligned 0x70-byte size/drop shape.
macro_rules! define_l1_err {
    ($($v:ident),* $(,)?) => {
        #[derive(Debug)]
        pub enum L1Err {
            Pad([u128; 6]),
            Msg1(String),
            List2(Vec<String>),
            Dyn3(Box<dyn core::any::Any + Send>),
            Msg4(String),
            List5(Vec<String>),
            Dyn6(Box<dyn core::any::Any + Send>),
            $($v,)*
            PriceBand(f64),
            V064, V065, V066, V067, V068, V069, V06a, V06b,
            InsufficientAvail(f64),
            MaxNotional,
            V06e, V06f, V070, V071, V072, V073, V074, V075, V076, V077,
            RateLimited(bool),
            V079, V07a, V07b, V07c, V07d, V07e, V07f,
            V080, V081, V082, V083, V084, V085, V086, V087, V088, V089, V08a, V08b, V08c, V08d, V08e, V08f,
            V090, V091, V092, V093, V094, V095, V096, V097, V098, V099, V09a, V09b, V09c, V09d, V09e, V09f,
            V0a0, V0a1, V0a2, V0a3, V0a4, V0a5, V0a6, V0a7, V0a8, V0a9, V0aa, V0ab, V0ac, V0ad, V0ae, V0af,
            V0b0, V0b1, V0b2, V0b3, V0b4, V0b5, V0b6, V0b7, V0b8, V0b9, V0ba, V0bb, V0bc, V0bd, V0be, V0bf,
            V0c0, V0c1, V0c2, V0c3, V0c4, V0c5, V0c6, V0c7,
            MinNotional(BookErr, u32),
            V0c9, V0ca, V0cb, V0cc, V0cd, V0ce, V0cf,
            V0d0, V0d1, V0d2, V0d3, V0d4, V0d5, V0d6, V0d7, V0d8, V0d9, V0da, V0db, V0dc, V0dd,
            InvalidMovedRef,
            V0df,
            V0e0, V0e1, V0e2, V0e3, V0e4, V0e5, V0e6, V0e7, V0e8, V0e9, V0ea, V0eb, V0ec, V0ed, V0ee, V0ef,
            V0f0, V0f1, V0f2, V0f3, V0f4, V0f5, V0f6, V0f7, V0f8, V0f9, V0fa, V0fb, V0fc, V0fd, V0fe, V0ff,
            V100, V101, V102, V103, V104, V105, V106, V107, V108, V109, V10a, V10b, V10c, V10d, V10e, V10f,
            V110, V111, V112, V113, V114, V115, V116, V117, V118, V119, V11a, V11b, V11c, V11d, V11e, V11f,
            V120, V121, V122, V123, V124, V125, V126, V127, V128, V129, V12a, V12b, V12c, V12d, V12e, V12f,
            V130, V131, V132, V133, V134, V135, V136, V137, V138, V139, V13a, V13b, V13c, V13d, V13e, V13f,
            V140, V141, V142, V143, V144, V145, V146, V147, V148, V149, V14a, V14b, V14c, V14d, V14e, V14f,
            V150, V151, V152, V153, V154, V155,
            UnknownPdi,
            V157, V158, V159, V15a, V15b, V15c, V15d, V15e, V15f,
            V160, V161, V162, V163, V164, V165, V166, V167, V168, V169, V16a, V16b, V16c, V16d, V16e, V16f,
            V170, V171, V172, V173, V174, V175, V176, V177, V178, V179, V17a, V17b, V17c, V17d, V17e, V17f,
            V180, V181, V182, V183, V184, V185, V186, V187, V188, V189, V18a, V18b, V18c, V18d, V18e, V18f,
            V190, V191, V192, V193, V194, V195, V196, V197, V198, V199, V19a, V19b,
            UserBlocked,
            V19d, V19e, V19f, V1a0,
            Last,
        }
    };
}

define_l1_err!(
    V007, V008, V009, V00a, V00b, V00c, V00d, V00e, V00f, V010, V011, V012, V013, V014, V015, V016,
    V017, V018, V019, V01a, V01b, V01c, V01d, V01e, V01f, V020, V021, V022, V023, V024, V025, V026,
    V027, V028, V029, V02a, V02b, V02c, V02d, V02e, V02f, V030, V031, V032, V033, V034, V035, V036,
    V037, V038, V039, V03a, V03b, V03c, V03d, V03e, V03f, V040, V041, V042, V043, V044, V045, V046,
    V047, V048, V049, V04a, V04b, V04c, V04d, V04e, V04f, V050, V051, V052, V053, V054, V055, V056,
    V057, V058, V059, V05a, V05b, V05c, V05d, V05e, V05f, V060, V061, V062,
);

impl BookErr {
    /// Convert a book-level error into `L1Err::MinNotional` with the wire asset code.
    ///
    /// Build devices documented in README.md:
    /// 1. `core::hint::cold_path()` on the HIP-3 perp-dex range (`10_000..=99_899_999`)
    ///    keeps the `+100_000` adjustment in the cold tail block (`+0x919`).
    /// 2. Constructing `L1Err::MinNotional(self, 0)` and then updating the wire-asset
    ///    slot via `if let` preserves the #115 store order (`+0x18`, `+0x20`, `+0x10`, `+0x14`)
    ///    when ThinLTO inlines this helper into the caller.
    pub fn into_l1_err(self, asset: usize) -> L1Err {
        let p = asset / 10_000;
        let w = if p == 0 {
            asset as u32
        } else if p.checked_add(10).is_some_and(|x| x <= 9_999) {
            core::hint::cold_path();
            (asset + 100_000) as u32
        } else {
            u32::MAX
        };
        let mut err = L1Err::MinNotional(self, 0);
        if let L1Err::MinNotional(_, ref mut a) = err {
            *a = w;
        }
        err
    }
}

#[inline(never)]
pub fn user_blocked(u: &User) -> bool {
    black_box(u);
    black_box(false)
}

#[inline(never)]
pub fn available_notional(ch: &Clearinghouse, mut u: Option<User>, asset: usize, ten: u64) -> u64 {
    black_box((ch, &mut u, asset, ten));
    black_box(0)
}

#[inline(never)]
pub fn skip_min_notional(
    ch: &Clearinghouse,
    mut u: User,
    asset: usize,
    sz: u64,
    side: Side,
) -> bool {
    u[0] ^= 1;
    black_box((ch, &mut u, asset, sz, side));
    black_box(false)
}

#[inline(never)]
pub fn band_exempt(u: &User) -> bool {
    black_box(u);
    black_box(false)
}

#[inline(never)]
pub fn make_stamp(mut d: DateTriple) -> u64 {
    d.0 ^= 1;
    black_box(&mut d);
    black_box(0)
}
