#![forbid(unsafe_code)]
#![allow(dead_code, unused_variables)]

use std::hint::black_box;

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct Spot(pub usize);

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct User(pub [u8; 20]);

#[derive(Copy, Clone, Eq, Debug)]
pub struct Cloid(pub [u8; 16]);

impl Cloid {
    #[inline]
    pub fn zero() -> Self {
        Self([0u8; 16])
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl PartialEq for Cloid {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Side {
    Bid = 0,
    Ask = 1,
}

impl Side {
    #[inline(always)]
    pub fn from_bool(is_buy: bool) -> Self {
        if is_buy { Self::Bid } else { Self::Ask }
    }
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Tif {
    Alo = 0,
    Ioc = 1,
    Gtc = 2,
    FrontendMarket = 3,
    LiquidationMarket = 4,
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Tpsl {
    Tp = 0,
    Sl = 1,
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct TriggerOrderWire {
    pub trigger_px: u64,
    pub is_market: bool,
    pub tpsl: Tpsl,
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct LimitOrderType {
    pub tif: Tif,
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum OrderTypeWire {
    Limit(LimitOrderType),
    Trigger(TriggerOrderWire),
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct TriggerOrder {
    pub is_market: bool,
    pub trigger_px: u64,
    pub tpsl: Tpsl,
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum OrderType {
    Limit(LimitOrderType),
    Trigger(TriggerOrder),
}

#[derive(Copy, Clone, Debug)]
pub enum OuterAsset {
    Perp(usize),
    Spot(Spot),
}

#[derive(Debug)]
pub enum BookErr {
    Payload(String, u64),
    U00,
    U01,
    U02,
    U03,
    U04,
    U05,
    U06,
    U07,
    U08,
    U09,
    U10,
    U11,
    U12,
    U13,
    U14,
    U15,
    U16,
    U17,
    U18,
    U19,
    U20,
    U21,
    U22,
    U23,
    U24,
    U25,
    U26,
}

#[repr(C, align(16))]
#[derive(Debug)]
pub struct Aligned16(pub [u8; 0x60]);

#[derive(Debug)]
pub enum Error {
    V000(Aligned16),
    V001(u8), V002(String), V003(Vec<u8>), V004(Vec<u16>), V005(Vec<u32>), V006(Vec<u64>),
    V007(Vec<String>), V008(Box<u8>), V009(Box<u16>), V00a(Box<u32>), V00b(Box<u64>),
    V00c(Box<[u8; 32]>), V00d(String, String), V00e(String, Vec<u8>), V00f(u64),
    V010(u64), V011(u64), V012(u64), V013(u64), V014(u64), V015(u64), V016(u64), V017(u64),
    V018(u64), V019(u64), V01a(u64), V01b(u64), V01c(u64), V01d(u64), V01e(u64), V01f(u64),
    E020, E021, E022, E023, E024, E025, E026, E027,
    E028, E029, E02a, E02b, E02c, E02d, E02e, E02f,
    E030, E031, E032, E033, E034, E035, E036, E037,
    E038, E039, E03a, E03b, E03c, E03d, E03e, E03f,
    E040, E041, E042, E043, E044, E045, E046, E047,
    E048, E049, E04a, E04b, E04c, E04d, E04e, E04f,
    E050, E051, E052, E053, E054, E055, E056, E057,
    E058, E059, E05a, E05b, E05c, E05d, E05e, E05f,
    E060, E061, E062, E063, E064, E065, E066, NotSpotAsset,
    E068, E069, E06a, E06b, OrderNtlTooLarge(f64), OrderNtlOverflow, E06e, E06f,
    E070, E071, E072, E073, E074, E075, E076, E077,
    MarketStatus(u8), E079, E07a, E07b, E07c, E07d, E07e, E07f,
    E080, E081, E082, E083, CloidZero, InvalidTif, E086, E087,
    E088, E089, E08a, E08b, E08c, E08d, E08e, E08f,
    E090, E091, E092, E093, E094, E095, E096, E097,
    E098, E099, E09a, E09b, E09c, E09d, E09e, E09f,
    E0a0, E0a1, E0a2, E0a3, E0a4, E0a5, E0a6, E0a7,
    E0a8, E0a9, E0aa, E0ab, E0ac, E0ad, E0ae, E0af,
    E0b0, E0b1, E0b2, E0b3, E0b4, E0b5, E0b6, E0b7,
    E0b8, E0b9, E0ba, E0bb, E0bc, E0bd, E0be, E0bf,
    E0c0, E0c1, E0c2, E0c3, E0c4, E0c5, E0c6, E0c7,
    BookInsert(BookErr, u32), E0c9, E0ca, E0cb, E0cc, E0cd, E0ce, E0cf,
    E0d0, E0d1, E0d2, E0d3, E0d4, E0d5, E0d6, E0d7,
    E0d8, E0d9, E0da, E0db, E0dc, E0dd, E0de, E0df,
    E0e0, E0e1, E0e2, E0e3, E0e4, E0e5, E0e6, E0e7,
    E0e8, E0e9, E0ea, E0eb, E0ec, E0ed, E0ee, E0ef,
    E0f0, E0f1, E0f2, E0f3, E0f4, E0f5, E0f6, E0f7,
    E0f8, E0f9, E0fa, E0fb, E0fc, E0fd, E0fe, E0ff,
    E100, E101, E102, E103, E104, E105, E106, E107,
    E108, E109, E10a, E10b, E10c, E10d, E10e, E10f,
    E110, E111, E112, E113, E114, E115, E116, E117,
    E118, E119, E11a, E11b, E11c, E11d, E11e, E11f,
    E120, E121, E122, E123, E124, E125, E126, E127,
    E128, E129, E12a, E12b, E12c, E12d, E12e, E12f,
    E130, E131, E132, E133, E134, E135, E136, E137,
    E138, E139, E13a, E13b, E13c, E13d, E13e, E13f,
    E140, E141, E142, E143, E144, E145, E146, E147,
    E148, E149, E14a, E14b, E14c, E14d, E14e, E14f,
    E150, E151, E152, E153, E154, E155, E156, E157,
    E158, E159, E15a, E15b, E15c, E15d, E15e, E15f,
    E160, E161, E162, E163, E164, E165, E166, E167,
    E168, E169, E16a, E16b, E16c, E16d, E16e, E16f,
    E170, E171, E172, E173, E174, E175, E176, E177,
    E178, E179, E17a, E17b, E17c, E17d, E17e, E17f,
    E180, E181, E182, E183, E184, E185, E186, E187,
    E188, E189, E18a, E18b, E18c, E18d, E18e, E18f,
    E190, E191, E192, E193, E194, E195, E196, E197,
    E198, E199, E19a, E19b, ReduceOnlyRequired, E19d, E19e, E19f,
    E1a0, E1a1,
}

#[repr(C)]
pub struct SpotMeta {
    pub pad: [u8; 0x10],
}

#[repr(C)]
pub struct SpotClearinghouse {
    pub pad: [u8; 0x10],
    pub meta: SpotMeta,
}

#[repr(C)]
pub struct AssetMap {
    pub pad: [u8; 0x10],
}

#[repr(C)]
pub struct SpotBooks {
    pub pad: [u8; 0x10],
}

pub trait Aux {
    const TAG: u8;
}

pub struct NoopAux;
impl Aux for NoopAux {
    const TAG: u8 = 0;
}

pub struct NoopAuxB;
impl Aux for NoopAuxB {
    const TAG: u8 = 1;
}

#[repr(C)]
pub struct LiveAux(pub [u8; 0xb70]);
impl Aux for LiveAux {
    const TAG: u8 = 2;
}

#[repr(C)]
pub struct Exchange<A: Aux> {
    pub pad0: [u8; 0x80],
    pub spot_clearinghouse: SpotClearinghouse,
    pub pad1: [u8; 0x7c0 - 0xa0],
    pub aux: A,
    pub asset_map: AssetMap,
    pub pad2: [u8; 0x3ad8 - 0x7c0 - 0x10],
    pub spot_books: SpotBooks,
    pub pad3: [u8; 0x4220 - 0x3ad8 - 0x10],
    pub max_px_ratio: f64,
}

const _: () = {
    assert!(core::mem::offset_of!(SpotClearinghouse, meta) == 0x10);
    assert!(core::mem::size_of::<LiveAux>() == 0xb70);
    assert!(core::mem::offset_of!(Exchange<NoopAux>, spot_clearinghouse) == 0x80);
    assert!(core::mem::offset_of!(Exchange<NoopAux>, asset_map) == 0x7c0);
    assert!(core::mem::offset_of!(Exchange<NoopAux>, spot_books) == 0x3ad8);
    assert!(core::mem::offset_of!(Exchange<NoopAux>, max_px_ratio) == 0x4220);
    assert!(core::mem::offset_of!(Exchange<NoopAuxB>, asset_map) == 0x7c0);
    assert!(core::mem::offset_of!(Exchange<NoopAuxB>, spot_books) == 0x3ad8);
    assert!(core::mem::offset_of!(Exchange<NoopAuxB>, max_px_ratio) == 0x4220);
    assert!(core::mem::offset_of!(Exchange<LiveAux>, spot_clearinghouse) == 0x80);
    assert!(core::mem::offset_of!(Exchange<LiveAux>, asset_map) == 0x1330);
    assert!(core::mem::offset_of!(Exchange<LiveAux>, spot_books) == 0x4648);
    assert!(core::mem::offset_of!(Exchange<LiveAux>, max_px_ratio) == 0x4d90);
};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SpotOrderInput {
    pub sz: Option<u64>,
    pub order_type: OrderType,
    pub limit_px: u64,
    pub spot: Spot,
    pub side: Side,
    pub reduce_only: bool,
    pub cloid: Option<Cloid>,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct BalanceInfo(pub u64, pub u32, pub u32);

pub struct BalanceCheckReq {
    pub info: BalanceInfo,
    pub user: User,
    pub spot: Spot,
    pub side: Side,
    pub sz: u64,
    pub limit_px: u64,
    pub flag: bool,
}

// Base GOT-called helpers (cross-crate ABI boundaries):
#[inline(never)]
pub fn parse_outer_asset(asset: u32, map: &AssetMap, spot_meta: &SpotMeta) -> Result<OuterAsset, Error> {
    black_box((asset, map, spot_meta));
    black_box(Ok(OuterAsset::Spot(Spot(0))))
}

#[inline(never)]
pub fn user_is_restricted(user: &User) -> bool {
    black_box(user);
    black_box(false)
}

#[inline(never)]
pub fn spot_ref_px(ch: &SpotClearinghouse, spot: Spot, books: &SpotBooks) -> u64 {
    black_box((ch, spot, books));
    black_box(1)
}

#[inline(never)]
pub fn quote_balance_mode(ch: &SpotClearinghouse, spot: Spot) -> u8 {
    black_box((ch, spot));
    black_box(0)
}

#[inline(never)]
pub fn get_balance_info(ch: &SpotClearinghouse, spot: Spot, books: &SpotBooks) -> BalanceInfo {
    black_box((ch, spot, books));
    black_box(BalanceInfo(0, 0, 0))
}

#[inline(never)]
pub fn validate_px(
    ch: &SpotClearinghouse,
    spot: Spot,
    user: &User,
    limit_px: u64,
    ref_px: u64,
    max_ratio: f64,
) -> Result<(), Error> {
    black_box((ch, spot, user, limit_px, ref_px, max_ratio));
    black_box(Ok(()))
}

pub const MAX_NTL_CAP: u64 = (i64::MAX as u64) - 1;
pub const BASE_NTL_LIMIT: u64 = 50_000_000_000_000;

#[inline]
pub fn checked_mul_ntl_inl(px: u64, sz: u64) -> Option<u64> {
    let v = px.checked_mul(sz)?;
    if v <= MAX_NTL_CAP { Some(v) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloid_zero_and_eq() {
        assert_eq!(Cloid::zero(), Cloid([0u8; 16]));
        assert_ne!(Cloid::zero(), Cloid([1u8; 16]));
    }

    #[test]
    fn side_from_bool() {
        assert_eq!(Side::from_bool(true), Side::Bid);
        assert_eq!(Side::from_bool(false), Side::Ask);
    }

    #[test]
    fn checked_mul_ntl_bounds() {
        assert_eq!(checked_mul_ntl_inl(1_000, 500), Some(500_000));
        assert_eq!(checked_mul_ntl_inl(MAX_NTL_CAP, 1), Some(MAX_NTL_CAP));
        assert_eq!(checked_mul_ntl_inl(MAX_NTL_CAP + 1, 1), None);
        assert_eq!(checked_mul_ntl_inl(u64::MAX, 2), None);
    }

    #[test]
    fn exchange_layout_offsets() {
        assert_eq!(core::mem::offset_of!(Exchange<NoopAux>, asset_map), 0x7c0);
        assert_eq!(core::mem::offset_of!(Exchange<NoopAux>, spot_books), 0x3ad8);
        assert_eq!(core::mem::offset_of!(Exchange<NoopAux>, max_px_ratio), 0x4220);
        assert_eq!(core::mem::offset_of!(Exchange<LiveAux>, asset_map), 0x1330);
        assert_eq!(core::mem::offset_of!(Exchange<LiveAux>, spot_books), 0x4648);
        assert_eq!(core::mem::offset_of!(Exchange<LiveAux>, max_px_ratio), 0x4d90);
    }
}
