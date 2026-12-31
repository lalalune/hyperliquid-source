#![forbid(unsafe_code)]
#![allow(dead_code, unused_variables)]

use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use std::mem::{align_of, offset_of, size_of};

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Token(pub usize);
impl Token {
    pub const USDC: Self = Self(0);
}

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Spot(pub usize);

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct User(pub [u8; 20]);
impl User {
    #[inline(always)]
    pub fn zero() -> Self {
        Self([0u8; 20])
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct Time {
    pub date: i32,
    pub secs: u32,
    pub frac: u32,
}

#[derive(Copy, Clone, Debug)]
pub struct Px16(pub [u32; 4]);

#[derive(Copy, Clone, Debug)]
pub struct Sub420e860 {
    pub a: usize,
    pub b: u64,
    pub f0: f64,
    pub f1: f64,
}

#[derive(Copy, Clone, Debug)]
pub struct Sub420e760(pub [u64; 9]);

#[derive(Copy, Clone, Debug)]
pub enum CheckKind {
    V0 = 0,
    V1 = 1,
    V2 = 2,
    V3 = 3,
    V4 = 4,
}

#[repr(C, align(16))]
pub struct Aligned16(pub [u8; 0x60]);

macro_rules! def_error {
    ($($v:ident),*) => {
        pub enum Error {
            V000(Aligned16),
            V001(u8),
            V002(String),
            V003(Vec<u8>),
            V004(Vec<u16>),
            V005(Vec<u32>),
            V006(Vec<u64>),
            V007(Vec<String>),
            V008(Box<u8>),
            V009(Box<u16>),
            V00a(Box<u32>),
            V00b(Box<u64>),
            V00c(Box<[u8; 32]>),
            V00d(String, String),
            V00e(String, Vec<u8>),
            V00f(BTreeSet<usize>),
            V010(BTreeMap<usize, usize>),
            V011(BTreeMap<String, u64>),
            V012(Option<String>),
            V013(Option<Vec<u8>>),
            V014(Box<String>),
            V015(Vec<(u64, u64)>),
            V016(BTreeSet<String>),
            V017(BTreeMap<u64, String>),
            V018(Vec<Box<u64>>),
            V019(Box<Vec<u8>>),
            V01a(String, u64, String),
            V01b(Vec<i32>, String),
            V01c(BTreeSet<u64>, String),
            V01d(Box<[u64; 8]>),
            V01e(Vec<[u8; 16]>),
            V01f(BTreeMap<usize, Vec<u8>>),
            $($v,)*
            Custom(&'static str),
            E0ef, E0f0, E0f1, E0f2, E0f3, E0f4, E0f5, E0f6, E0f7, E0f8, E0f9, E0fa, E0fb, E0fc, E0fd, E0fe,
            E0ff, E100, E101, E102, E103, E104, E105, E106, E107, E108, E109,
            V10a,
            E10b, E10c, E10d, E10e, E10f, E110, E111, E112, E113, E114, E115, E116, E117, E118, E119, E11a,
            E11b, E11c, E11d, E11e, E11f, E120, E121, E122, E123, E124, E125, E126, E127, E128, E129, E12a,
            E12b, E12c, E12d, E12e, E12f, E130, E131, E132, E133, E134, E135, E136, E137, E138, E139, E13a,
            E13b, E13c, E13d, E13e, E13f, E140, E141, E142, E143, E144, E145, E146, E147, E148, E149, E14a,
            E14b, E14c, E14d, E14e, E14f, E150, E151,
            V152,
            E153, E154, E155, E156, E157, E158, E159, E15a, E15b, E15c, E15d, E15e, E15f, E160, E161, E162,
            E163, E164, E165, E166, E167, E168, E169, E16a, E16b, E16c, E16d, E16e, E16f, E170, E171, E172,
            E173, E174, E175, E176, E177, E178, E179, E17a, E17b, E17c, E17d, E17e, E17f, E180, E181, E182,
            E183, E184, E185, E186, E187, E188, E189, E18a, E18b, E18c, E18d, E18e, E18f, E190, E191, E192,
            E193, E194, E195, E196, E197, E198, E199, E19a, E19b, E19c, E19d, E19e, E19f, E1a0, E1a1,
        }
    };
}

def_error!(
    E020, E021, E022, E023, E024, E025, E026, E027, E028, E029, E02a, E02b, E02c, E02d, E02e, E02f,
    E030, E031, E032, E033, E034, E035, E036, E037, E038, E039, E03a, E03b, E03c, E03d, E03e, E03f,
    E040, E041, E042, E043, E044, E045, E046, E047, E048, E049, E04a, E04b, E04c, E04d, E04e, E04f,
    E050, E051, E052, E053, E054, E055, E056, E057, E058, E059, E05a, E05b, E05c, E05d, E05e, E05f,
    E060, E061, E062, E063, E064, E065, E066, E067, E068, E069, E06a, E06b, E06c, E06d, E06e, E06f,
    E070, E071, E072, E073, E074, E075, E076, E077, E078, E079, E07a, E07b, E07c, E07d, E07e, E07f,
    E080, E081, E082, E083, E084, E085, E086, E087, E088, E089, E08a, E08b, E08c, E08d, E08e, E08f,
    E090, E091, E092, E093, E094, E095, E096, E097, E098, E099, E09a, E09b, E09c, E09d, E09e, E09f,
    E0a0, E0a1, E0a2, E0a3, E0a4, E0a5, E0a6, E0a7, E0a8, E0a9, E0aa, E0ab, E0ac, E0ad, E0ae, E0af,
    E0b0, E0b1, E0b2, E0b3, E0b4, E0b5, E0b6, E0b7, E0b8, E0b9, E0ba, E0bb, E0bc, E0bd, E0be, E0bf,
    E0c0, E0c1, E0c2, E0c3, E0c4, E0c5, E0c6, E0c7, E0c8, E0c9, E0ca, E0cb, E0cc, E0cd, E0ce, E0cf,
    E0d0, E0d1, E0d2, E0d3, E0d4, E0d5, E0d6, E0d7, E0d8, E0d9, E0da, E0db, E0dc, E0dd, E0de, E0df,
    E0e0, E0e1, E0e2, E0e3, E0e4, E0e5, E0e6, E0e7, E0e8, E0e9, E0ea, E0eb, E0ec, E0ed
);

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct NativeTokenOpt {
    pub is_some: bool,
    pub token: Token,
}

impl NativeTokenOpt {
    #[inline(always)]
    pub fn ok_or<E>(self, err: E) -> Result<Token, E> {
        if self.is_some {
            Ok(self.token)
        } else {
            Err(err)
        }
    }
}

#[repr(C)]
pub struct SpotInfo {
    pub tokens: [Token; 2],
    pub pad: [u64; 2],
}

#[repr(C)]
pub struct TokenInfo {
    pub pad0: [u64; 10],
    pub spots: Vec<Spot>,
    pub pad1: [u8; 0x158 - 0x68],
}

#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<SpotInfo>,
    pub token_infos: Vec<TokenInfo>,
}

impl SpotMeta {
    #[inline(always)]
    pub fn token_info(&self, token: Token) -> &TokenInfo {
        self.token_infos.get(token.0).unwrap()
    }

    #[inline(always)]
    pub fn spot_info(&self, spot: Spot) -> &SpotInfo {
        &self.spot_infos[spot.0]
    }

    #[inline(never)]
    pub fn quote_token_is_valid(&self, spot: usize, flag: bool) -> Option<Token> {
        if black_box(false) {
            panic!();
        }
        black_box((self, spot, flag));
        black_box(Some(Token(spot)))
    }

    #[inline(never)]
    pub fn px_divisor(&self, token: Token) -> u64 {
        if black_box(false) {
            panic!();
        }
        black_box((self, token));
        black_box(1)
    }

    #[inline(never)]
    pub fn register_quote_token(
        &mut self,
        token: Token,
        time: &Time,
        is_quote: bool,
    ) -> Result<(), Error> {
        if black_box(false) {
            panic!();
        }
        black_box((self, token, time, is_quote));
        black_box(Ok(()))
    }

    #[inline(never)]
    pub fn pair_spot(&self, base: Token, quote: Token) -> Option<Spot> {
        if black_box(false) {
            panic!();
        }
        black_box((self, base, quote));
        black_box(Some(Spot(0)))
    }

    #[inline(never)]
    pub fn usdc_spot(&self, token: Token) -> Option<Spot> {
        if black_box(false) {
            panic!();
        }
        black_box((self, token));
        black_box(Some(Spot(0)))
    }
}

#[repr(C)]
pub struct SpotClearinghouse {
    pub native_token: NativeTokenOpt,
    pub meta: SpotMeta,
}

impl SpotClearinghouse {
    #[inline(never)]
    pub fn mark_px(&self, spot: Spot, books: &Books) -> u64 {
        if black_box(false) {
            panic!();
        }
        black_box((self, spot, books));
        black_box(1)
    }
}

#[repr(C)]
pub struct HalfBook {
    pub data: [u64; 21],
}

#[repr(C)]
pub struct Book {
    pub bids: HalfBook,
    pub asks: [u8; 0x120 - 0xa8],
}

#[repr(C)]
pub struct Books {
    pub books: Vec<Book>,
}

impl Books {
    #[inline(always)]
    pub fn get(&self, spot: Spot) -> &Book {
        &self.books[spot.0]
    }
}

#[repr(C)]
pub struct Field4038 {
    pub map: BTreeMap<usize, Sub420e760>,
}

impl Field4038 {
    #[inline(never)]
    pub fn lookup(&self, ch: &SpotClearinghouse, token: Token) -> Option<Sub420e860> {
        if black_box(false) {
            panic!();
        }
        black_box((self, ch, token));
        black_box(None)
    }

    #[inline(never)]
    pub fn compute_entry(
        a: usize,
        meta: &SpotMeta,
        b: u64,
        f0: f64,
        f1: f64,
    ) -> Option<Sub420e760> {
        if black_box(false) {
            panic!();
        }
        black_box((a, meta, b, f0, f1));
        black_box(None)
    }
}

pub trait Aux {}

pub struct NoopAuxA;
impl Aux for NoopAuxA {}

pub struct NoopAuxB;
impl Aux for NoopAuxB {}

#[repr(C)]
pub struct LiveAux(pub [u8; 0xb70]);
impl Aux for LiveAux {}

#[repr(C)]
pub struct Exchange<A: Aux> {
    pub pad0: [u8; 0x60],
    pub time: Time,
    pub pad1: [u8; 0x14],
    pub spot_clearinghouse: SpotClearinghouse,
    pub pad_pre_aux: [u8; 0x7c0 - 0xc0],
    pub aux: A,
    pub pad2: [u8; 0xb9a - 0x7c0],
    pub flag_b9a: bool,
    pub pad3: [u8; 0x3ad8 - 0xb9b],
    pub spot_books: Books,
    pub pad4: [u8; 0x4038 - 0x3af0],
    pub field_4038: Field4038,
}

#[inline(never)]
pub fn check_deployer<A: Aux>(ex: &Exchange<A>, user: &User, token: Token) -> bool {
    if black_box(false) {
        panic!();
    }
    black_box((ex, user, token));
    black_box(true)
}

#[inline(never)]
pub fn f64_to_px16(v: f64) -> Result<Px16, Error> {
    if black_box(false) {
        panic!();
    }
    black_box(v);
    black_box(Ok(Px16([0; 4])))
}

const _: () = {
    assert!(size_of::<Time>() == 12 && align_of::<Time>() == 4);
    assert!(size_of::<Error>() == 0x70 && align_of::<Error>() == 16);
    assert!(size_of::<Result<(), Error>>() == 0x70);
    assert!(size_of::<Result<Spot, Error>>() == 0x70);
    assert!(size_of::<Result<Px16, Error>>() == 0x70);
    assert!(size_of::<TokenInfo>() == 0x158);
    assert!(size_of::<SpotInfo>() == 0x20);
    assert!(size_of::<Book>() == 0x120);
    assert!(offset_of!(Exchange<NoopAuxA>, time) == 0x60);
    assert!(offset_of!(Exchange<NoopAuxA>, spot_clearinghouse) == 0x80);
    assert!(offset_of!(Exchange<NoopAuxA>, flag_b9a) == 0xb9a);
    assert!(offset_of!(Exchange<NoopAuxA>, spot_books) == 0x3ad8);
    assert!(offset_of!(Exchange<NoopAuxA>, field_4038) == 0x4038);
    assert!(offset_of!(Exchange<NoopAuxB>, flag_b9a) == 0xb9a);
    assert!(offset_of!(Exchange<NoopAuxB>, spot_books) == 0x3ad8);
    assert!(offset_of!(Exchange<NoopAuxB>, field_4038) == 0x4038);
    assert!(offset_of!(Exchange<LiveAux>, time) == 0x60);
    assert!(offset_of!(Exchange<LiveAux>, spot_clearinghouse) == 0x80);
    assert!(offset_of!(Exchange<LiveAux>, flag_b9a) == 0x170a);
    assert!(offset_of!(Exchange<LiveAux>, spot_books) == 0x4648);
    assert!(offset_of!(Exchange<LiveAux>, field_4038) == 0x4ba8);
};
