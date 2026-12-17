//! Clean-room safe Rust reconstruction of 3 previously unmatched first-party
//! node #115 `exchange` (#3919) FDEs:
//! - `0x2784fc0..0x27852ae` (750 B): `<Result<SmallMapDirect<u64, V32B>, BigErr> as FromIterator>::from_iter`
//! - `0x50fab20..0x50fae1e` (766 B): `<Result<SmallMap<u64, V32>, BigErr> as FromIterator>::from_iter` (CGU 1)
//! - `0x50fb780..0x50fba7e` (766 B): `<Result<SmallMap<u64, V32>, BigErr> as FromIterator>::from_iter` (CGU 2)
//!
//! Independently authored with `#![forbid(unsafe_code)]`.
#![forbid(unsafe_code)]
#![allow(dead_code)]

use core::hint::black_box;
use core::num::NonZeroU64;
use std::collections::{BTreeMap, VecDeque};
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

#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct V32 {
    pub a: u64,
    pub s: String,
}

#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct V32B {
    pub a: u64,
    pub s: String,
}

pub enum SmallMap<K, V> {
    Large(BTreeMap<K, V>),
    Small(VecDeque<(K, V)>),
}
impl<K: Ord, V> FromIterator<(K, V)> for SmallMap<K, V> {
    fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        let v: Vec<(K, V)> = iter.into_iter().collect();
        Self::from_vec(v)
    }
}
impl<K: Ord, V> SmallMap<K, V> {
    #[inline(never)]
    pub fn from_vec(mut v: Vec<(K, V)>) -> Self {
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v.dedup_by(|a, b| a.0 == b.0);
        if v.len() > 64 {
            Self::Large(v.into_iter().collect())
        } else {
            Self::Small(VecDeque::from(v))
        }
    }
}

pub enum SmallMapDirect<K, V> {
    Large(BTreeMap<K, V>),
    Small(VecDeque<(K, V)>),
}
impl<K: Ord, V> FromIterator<(K, V)> for SmallMapDirect<K, V> {
    #[inline(never)]
    fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        let mut v: Vec<(K, V)> = iter.into_iter().collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v.dedup_by(|a, b| a.0 == b.0);
        if v.len() > 64 {
            Self::Large(v.into_iter().collect())
        } else {
            Self::Small(VecDeque::from(v))
        }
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

pub struct Iter80A(pub NonZeroU64, pub [u64; 9]);
impl Iterator for Iter80A {
    type Item = Result<(u64, V32), BigErr>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let mut acc = black_box(self.1[0]);
        if acc == 0 {
            return None;
        }
        for i in 1..9 {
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
        Some(Ok((
            acc,
            V32 {
                a: acc,
                s: String::from("v"),
            },
        )))
    }
}

pub struct Iter80B(pub NonZeroU64, pub [u64; 9]);
impl Iterator for Iter80B {
    type Item = Result<(u64, V32B), BigErr>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let mut acc = black_box(self.1[0]);
        if acc == 0 {
            return None;
        }
        for i in 1..9 {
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
        Some(Ok((
            acc,
            V32B {
                a: acc,
                s: String::from("v"),
            },
        )))
    }
}

#[inline(never)]
fn drain_bm(bm: BTreeMap<u64, V32>) -> Option<(u64, V32)> {
    let mut it = bm.into_iter();
    black_box((it.next(), it.next())).0
}

#[inline(never)]
fn drain_bmb(bm: BTreeMap<u64, V32B>) -> Option<(u64, V32B)> {
    let mut it = bm.into_iter();
    black_box((it.next(), it.next())).0
}

fn main() {
    let bm: BTreeMap<u64, V32> = black_box(BTreeMap::new());
    let _ = black_box(drain_bm(bm));
    let bmb: BTreeMap<u64, V32B> = black_box(BTreeMap::new());
    let _ = black_box(drain_bmb(bmb));

    let f_sm: fn(Iter80A) -> Result<SmallMap<u64, V32>, BigErr> =
        <Result<SmallMap<u64, V32>, BigErr> as FromIterator<_>>::from_iter;
    let f_v: fn(Iter80A) -> Result<Vec<(u64, V32)>, BigErr> =
        <Result<Vec<(u64, V32)>, BigErr> as FromIterator<_>>::from_iter;
    let f_b: fn(Iter80A) -> Result<Box<[(u64, V32)]>, BigErr> =
        <Result<Box<[(u64, V32)]>, BigErr> as FromIterator<_>>::from_iter;
    let f_smd: fn(Iter80B) -> Result<SmallMapDirect<u64, V32B>, BigErr> =
        <Result<SmallMapDirect<u64, V32B>, BigErr> as FromIterator<_>>::from_iter;
    black_box((f_sm, f_v, f_b, f_smd));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smallmap_layout_and_collect_small_and_large_paths() {
        assert_eq!(core::mem::size_of::<V32>(), 32);
        assert_eq!(core::mem::size_of::<(u64, V32)>(), 40);
        assert_eq!(core::mem::size_of::<SmallMap<u64, V32>>(), 32);
        assert_eq!(core::mem::size_of::<BigErr>(), 0x70);
        let nz = NonZeroU64::new(1).unwrap();
        let small: Result<SmallMap<u64, V32>, BigErr> = Iter80A(nz, [3, 1, 2, 3, 4, 5, 6, 7, 8]).collect();
        match small {
            Ok(SmallMap::Small(vd)) => assert_eq!(vd.len(), 3),
            _ => panic!("expected SmallMap::Small(3)"),
        }
        let large_vec: Vec<(u64, V32)> = (0..70)
            .map(|i| (i, V32 { a: i, s: format!("k{i}") }))
            .collect();
        match SmallMap::from_vec(large_vec) {
            SmallMap::Large(bm) => assert_eq!(bm.len(), 70),
            SmallMap::Small(_) => panic!("expected SmallMap::Large(70)"),
        }
        let direct: Result<SmallMapDirect<u64, V32B>, BigErr> = Iter80B(nz, [2, 1, 2, 3, 4, 5, 6, 7, 8]).collect();
        match direct {
            Ok(SmallMapDirect::Small(vd)) => assert_eq!(vd.len(), 2),
            _ => panic!("expected SmallMapDirect::Small(2)"),
        }
    }
}
