//! #115 conversion and the mode-2 subset of the shared decimal scaler.
use rust_decimal::{
    prelude::{FromPrimitive, ToPrimitive},
    Decimal,
};

// Layout projection based on RE-004-i3908-b19-wire-asset-and-scaled-product.
// The three scalar error tags are used here. Other payloads stand in for
// alignment, size, the Ok niche and nontrivial destruction.
#[repr(u16)]
#[derive(Debug)]
pub enum Failure {
    Units = 172,
    Invalid = 173,
    Float = 176,
    Pad([u128; 6]) = 0,
    Msg1(String) = 1,
    List2(Vec<String>) = 2,
    Dyn3(Box<dyn std::any::Any + Send>) = 3,
    Msg4(String) = 4,
    List5(Vec<String>) = 5,
    Dyn6(Box<dyn std::any::Any + Send>) = 6,
    Msg7(String) = 7,
    List8(Vec<String>) = 8,
    Dyn9(Box<dyn std::any::Any + Send>) = 9,
    Msg10(String) = 10,
    List11(Vec<String>) = 11,
    Dyn12(Box<dyn std::any::Any + Send>) = 12,
    Msg13(String) = 13,
    List14(Vec<String>) = 14,
    Dyn15(Box<dyn std::any::Any + Send>) = 15,
    Msg16(String) = 16,
    List17(Vec<String>) = 17,
    Dyn18(Box<dyn std::any::Any + Send>) = 18,
    Msg19(String) = 19,
    List20(Vec<String>) = 20,
    Dyn21(Box<dyn std::any::Any + Send>) = 21,
    Msg22(String) = 22,
    List23(Vec<String>) = 23,
    Dyn24(Box<dyn std::any::Any + Send>) = 24,
    Two25 {
        a: String,
        b: String,
    } = 25,
    Three26 {
        a: String,
        b: Vec<u64>,
        c: String,
    } = 26,
    Pair27(Box<(String, Vec<String>)>) = 27,
    Deep28(Vec<Vec<u64>>) = 28,
    Wide30 {
        n: u64,
        a: Vec<u32>,
        b: Option<String>,
    } = 30,
    Opt31 {
        n: [u64; 4],
        a: Option<Box<[u64; 9]>>,
        b: String,
    } = 31,
    Blocked = 0x1d,
    ZeroSize = 0x62,
    UnknownAsset(u64) = 0x64,
    UnknownAssetName(String) = 0x68,
    NoLimit = 0x6a,
    OverLimit = 0x6b,
    UnknownSpot = 0x75,
    UnknownTokenId = 0xfa,
    UnknownOutcome = 0xfc,
    NoDex = 0x156,
    Flagged = 0x103,
    Pairs {
        text: String,
        pairs: Vec<(u64, u64)>,
    } = 0x105,
    Static(&'static str) = 0xee,
    ZeroAmount = 0x172,
    CannotSpend = 0x18f,
    TokenRefused = 0x192,
    Mode(u8) = 0x193,
    TokenClosed = 0x195,
    Last = 0x1a1,
}

pub fn from_float(value: f64) -> Result<Decimal, Failure> {
    Ok(Decimal::from_f64(value).ok_or(Failure::Float)?)
}

#[inline(never)]
pub fn scale(value: &Decimal, mode: u8, digits: u8) -> Result<u64, Failure> {
    assert_eq!(mode, 2);
    let n = 10u64.checked_pow(digits.into()).ok_or(Failure::Units)?;
    let scaled = value.checked_mul(Decimal::from(n)).ok_or(Failure::Units)?;
    scaled
        .round()
        .to_u64()
        .filter(|&x| x < i64::MAX as u64)
        .ok_or(Failure::Units)
}

#[inline(never)]
pub fn succeeded(r: Result<(), Failure>) -> bool {
    r.is_ok()
}
