//! Clean-room safe Rust reconstruction of 9 previously unmatched first-party
//! node #115 `exchange` (#3919) FDEs:
//! - `0x2cdc020..0x2cdc130` (272 B): `<S54 as Clone>::clone` (100% raw-equal via pure ELF GOT/PLT)
//! - `0x27857a0`, `0x50f8f90`, `0x50fb3c0` (3 x 280 B): `<Result<Vec<u64>, BigErr> as FromIterator>::from_iter`
//! - `0x27858c0`, `0x50f9330`, `0x50f9cc0` (3 x 326 B): `<Result<Vec<(String, String)>, BigErr> as FromIterator>::from_iter`
//! - `0x2784cd0`, `0x50f91b0` (2 x 372 B): `<Result<Vec<Drop56>, BigErr> as FromIterator>::from_iter`
//!
//! Independently authored with `#![forbid(unsafe_code)]`.
#![forbid(unsafe_code)]
#![allow(dead_code)]

use core::hint::black_box;
use core::num::NonZeroU64;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

pub struct PanicDrop(pub u64);
impl Drop for PanicDrop {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("u");
        }
        black_box(&mut self.0);
    }
}

pub struct Drop56(pub [u64; 7]);
impl Drop for Drop56 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("u");
        }
        black_box(&mut self.0);
    }
}

macro_rules! make_big_err {
    ($($v:ident),*) => {
        pub enum BigErr {
            V0(u128, [u64; 10]),
            V1(PanicDrop, String, String, Vec<String>),
            V2([u8; 110]),
            $($v),*
        }
    };
}
make_big_err!(
    E003,E004,E005,E006,E007,E008,E009,E010,E011,E012,E013,E014,E015,E016,E017,E018,E019,E020,
    E021,E022,E023,E024,E025,E026,E027,E028,E029,E030,E031,E032,E033,E034,E035,E036,E037,E038,E039,E040,
    E041,E042,E043,E044,E045,E046,E047,E048,E049,E050,E051,E052,E053,E054,E055,E056,E057,E058,E059,E060,
    E061,E062,E063,E064,E065,E066,E067,E068,E069,E070,E071,E072,E073,E074,E075,E076,E077,E078,E079,E080,
    E081,E082,E083,E084,E085,E086,E087,E088,E089,E090,E091,E092,E093,E094,E095,E096,E097,E098,E099,E100,
    E101,E102,E103,E104,E105,E106,E107,E108,E109,E110,E111,E112,E113,E114,E115,E116,E117,E118,E119,E120,
    E121,E122,E123,E124,E125,E126,E127,E128,E129,E130,E131,E132,E133,E134,E135,E136,E137,E138,E139,E140,
    E141,E142,E143,E144,E145,E146,E147,E148,E149,E150,E151,E152,E153,E154,E155,E156,E157,E158,E159,E160,
    E161,E162,E163,E164,E165,E166,E167,E168,E169,E170,E171,E172,E173,E174,E175,E176,E177,E178,E179,E180,
    E181,E182,E183,E184,E185,E186,E187,E188,E189,E190,E191,E192,E193,E194,E195,E196,E197,E198,E199,E200,
    E201,E202,E203,E204,E205,E206,E207,E208,E209,E210,E211,E212,E213,E214,E215,E216,E217,E218,E219,E220,
    E221,E222,E223,E224,E225,E226,E227,E228,E229,E230,E231,E232,E233,E234,E235,E236,E237,E238,E239,E240,
    E241,E242,E243,E244,E245,E246,E247,E248,E249,E250,E251,E252,E253,E254,E255,E256,E257,E258,E259,E260,
    E261,E262,E263,E264,E265,E266,E267,E268,E269,E270,E271,E272,E273,E274,E275,E276,E277,E278,E279,E280,
    E281,E282,E283,E284,E285,E286,E287,E288,E289,E290,E291,E292,E293,E294,E295,E296,E297,E298,E299,E300,
    E301,E302,E303,E304,E305,E306,E307,E308,E309,E310,E311,E312,E313,E314,E315,E316,E317,E318,E319,E320,
    E321,E322,E323,E324,E325,E326,E327,E328,E329,E330,E331,E332,E333,E334,E335,E336,E337,E338,E339,E340,
    E341,E342,E343,E344,E345,E346,E347,E348,E349,E350,E351,E352,E353,E354,E355,E356,E357,E358,E359,E360,
    E361,E362,E363,E364,E365,E366,E367,E368,E369,E370,E371,E372,E373,E374,E375,E376,E377,E378,E379,E380,
    E381,E382,E383,E384,E385,E386,E387,E388,E389,E390,E391,E392,E393,E394,E395,E396,E397,E398,E399,E400,
    E401,E402,E403,E404,E405,E406,E407,E408,E409,E410,E411,E412,E413,E414,E415,E416,E417
);

pub struct Iter64(pub NonZeroU64, pub [u64; 7]);
impl Iterator for Iter64 {
    type Item = Result<u64, BigErr>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let mut acc = black_box(self.1[0]);
        if acc == 0 {
            return None;
        }
        for i in 1..7 {
            acc = acc.wrapping_mul(31).wrapping_add(black_box(self.1[i]));
            if acc == i as u64 {
                return Some(Err(BigErr::V1(
                    PanicDrop(acc),
                    String::from("a"),
                    String::from("b"),
                    Vec::new(),
                )));
            }
        }
        self.1[0] = self.1[0].wrapping_sub(1);
        Some(Ok(acc))
    }
}

pub struct Iter16(pub NonZeroU64, pub usize);
impl Iterator for Iter16 {
    type Item = Result<(String, String), BigErr>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let mut acc = black_box(self.1);
        if acc == 0 {
            return None;
        }
        for i in 1..8 {
            acc = acc
                .wrapping_mul(31)
                .wrapping_add(black_box(self.0.get() as usize));
            if acc == i {
                return Some(Err(BigErr::V1(
                    PanicDrop(acc as u64),
                    String::from("a"),
                    String::from("b"),
                    Vec::new(),
                )));
            }
        }
        self.1 = self.1.wrapping_sub(1);
        Some(Ok((String::from("x"), String::from("y"))))
    }
}

pub struct Iter16D56(pub NonZeroU64, pub usize);
impl Iterator for Iter16D56 {
    type Item = Result<Drop56, BigErr>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let mut acc = black_box(self.1);
        if acc == 0 {
            return None;
        }
        for i in 1..8 {
            acc = acc
                .wrapping_mul(31)
                .wrapping_add(black_box(self.0.get() as usize));
            if acc == i {
                return Some(Err(BigErr::V1(
                    PanicDrop(acc as u64),
                    String::from("a"),
                    String::from("b"),
                    Vec::new(),
                )));
            }
        }
        self.1 = self.1.wrapping_sub(1);
        Some(Ok(Drop56([acc as u64; 7])))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InnerStr(pub String);

#[derive(Debug, PartialEq, Eq)]
pub struct S54 {
    pub s1: String,
    pub z: u8,
    pub s2: InnerStr,
    pub x: u32,
    pub y: bool,
}
impl Clone for S54 {
    #[inline(never)]
    fn clone(&self) -> Self {
        Self {
            s1: self.s1.clone(),
            z: self.z,
            s2: self.s2.clone(),
            x: self.x,
            y: self.y,
        }
    }
}

fn main() {
    let nz = NonZeroU64::new(1).unwrap();
    let f1: fn(Iter64) -> Result<Vec<u64>, BigErr> =
        <Result<Vec<u64>, BigErr> as FromIterator<_>>::from_iter;
    let f1b: fn(Iter64) -> Result<Box<[u64]>, BigErr> =
        <Result<Box<[u64]>, BigErr> as FromIterator<_>>::from_iter;
    let f2: fn(Iter16) -> Result<Vec<(String, String)>, BigErr> =
        <Result<Vec<(String, String)>, BigErr> as FromIterator<_>>::from_iter;
    let f2b: fn(Iter16) -> Result<Box<[(String, String)]>, BigErr> =
        <Result<Box<[(String, String)]>, BigErr> as FromIterator<_>>::from_iter;
    let f3: fn(Iter16D56) -> Result<Vec<Drop56>, BigErr> =
        <Result<Vec<Drop56>, BigErr> as FromIterator<_>>::from_iter;
    let f3b: fn(Iter16D56) -> Result<Box<[Drop56]>, BigErr> =
        <Result<Box<[Drop56]>, BigErr> as FromIterator<_>>::from_iter;
    black_box((f1, f1b, f2, f2b, f3, f3b));
    let _ = black_box(black_box(Iter64(nz, [0; 7])).collect::<Result<Vec<u64>, BigErr>>());
    let _ = black_box(black_box(Iter64(nz, [0; 7])).collect::<Result<Box<[u64]>, BigErr>>());
    let s54 = black_box(S54 {
        s1: String::new(),
        z: 0,
        s2: InnerStr(String::new()),
        x: 0,
        y: false,
    });
    let _ = black_box(s54.clone());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn big_err_layout_and_collect_paths() {
        assert_eq!(core::mem::size_of::<BigErr>(), 0x70);
        assert_eq!(core::mem::align_of::<BigErr>(), 16);
        assert_eq!(core::mem::size_of::<Option<BigErr>>(), 0x70);
        assert_eq!(core::mem::size_of::<Drop56>(), 0x38);
        let nz = NonZeroU64::new(1).unwrap();
        let v1: Result<Vec<u64>, BigErr> = Iter64(nz, [0; 7]).collect();
        assert_eq!(v1.ok(), Some(Vec::new()));
        let v2: Result<Vec<(String, String)>, BigErr> = Iter16(nz, 2).collect();
        assert_eq!(v2.ok().map(|v| v.len()), Some(2));
        let v3: Result<Vec<Drop56>, BigErr> = Iter16D56(nz, 2).collect();
        assert_eq!(v3.ok().map(|v| v.len()), Some(2));
    }

    #[test]
    fn s54_clone_preserves_all_fields() {
        let orig = S54 {
            s1: String::from("perp-btc"),
            z: 7,
            s2: InnerStr(String::from("isolated")),
            x: 42,
            y: true,
        };
        let cloned = orig.clone();
        assert_eq!(cloned, orig);
        let empty = S54 {
            s1: String::new(),
            z: 0,
            s2: InnerStr(String::new()),
            x: 0,
            y: false,
        };
        assert_eq!(empty.clone(), empty);
    }
}
