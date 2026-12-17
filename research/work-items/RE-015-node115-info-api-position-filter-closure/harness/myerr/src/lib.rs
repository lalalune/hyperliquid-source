#![forbid(unsafe_code)]

/// 112-byte status enum: 418 tags, so `Result` niches 418 as `Ok`.
pub enum ApiError {
    V000,
    V001,
    V002,
    V003,
    V004,
    V005([u128; 6]),
    V006(u8),
    V007,
    V008,
    V009,
    V010,
    V011,
    V012,
    V013,
    V014,
    V015,
    V016,
    V017,
    V018,
    V019,
    V020,
    V021,
    V022,
    V023,
    V024,
    V025,
    V026,
    V027,
    V028,
    V029,
    V030,
    V031,
    V032,
    V033,
    V034,
    V035,
    V036,
    V037,
    V038,
    V039,
    V040,
    V041,
    V042,
    V043,
    V044,
    V045,
    V046,
    V047,
    V048,
    V049,
    V050,
    V051,
    V052,
    V053,
    V054,
    V055,
    V056,
    V057,
    V058,
    V059,
    V060,
    V061(Option<String>),
    V062(String),
    V063,
    V064,
    V065,
    V066,
    V067,
    V068,
    V069,
    V070,
    V071,
    V072,
    V073,
    V074,
    V075,
    V076,
    V077,
    V078,
    V079,
    V080,
    V081,
    V082(String),
    V083,
    V084,
    V085,
    V086,
    V087,
    V088,
    V089,
    V090,
    V091,
    V092,
    V093,
    V094,
    V095,
    V096,
    V097,
    V098,
    V099,
    V100(String),
    V101,
    V102,
    V103,
    V104(String),
    V105,
    V106,
    V107,
    V108,
    V109,
    V110,
    V111,
    V112,
    V113,
    V114,
    V115,
    V116,
    V117,
    V118,
    V119,
    V120,
    V121,
    V122,
    V123,
    V124,
    V125,
    V126(anyhow::Error),
    V127,
    V128,
    V129,
    V130,
    V131,
    V132,
    V133,
    V134(String),
    V135(String),
    V136,
    V137(anyhow::Error),
    V138,
    V139,
    V140,
    V141,
    V142,
    V143,
    V144,
    V145,
    V146,
    V147,
    V148,
    V149,
    V150,
    V151,
    V152,
    V153,
    V154,
    V155,
    V156,
    V157,
    V158,
    V159,
    V160,
    V161,
    V162,
    V163,
    V164,
    V165,
    V166,
    V167,
    V168,
    V169,
    V170,
    V171,
    V172,
    V173,
    V174,
    V175,
    V176,
    V177,
    V178,
    V179,
    V180,
    V181,
    V182,
    V183,
    V184,
    V185,
    V186,
    V187,
    V188,
    V189(String),
    V190,
    V191,
    V192(std::io::Error),
    V193,
    V194(Box<Result<String, std::io::Error>>),
    V195,
    V196,
    V197,
    V198,
    V199(String),
    V200,
    V201,
    V202,
    V203,
    V204,
    V205,
    V206,
    V207,
    V208,
    V209,
    V210,
    V211,
    V212,
    V213,
    V214,
    V215,
    V216,
    V217,
    V218,
    V219,
    V220,
    V221,
    V222,
    V223,
    V224,
    V225,
    V226,
    V227,
    V228,
    V229,
    V230,
    V231,
    V232,
    V233,
    V234,
    V235,
    V236,
    V237,
    V238,
    V239,
    V240(String, Vec<u128>),
    V241,
    V242,
    V243,
    V244,
    V245,
    V246,
    V247,
    V248,
    V249,
    V250,
    V251,
    V252,
    V253,
    V254,
    V255,
    V256,
    V257,
    V258,
    V259,
    V260,
    V261,
    V262,
    V263(String),
    V264,
    V265(String),
    V266,
    V267,
    V268,
    V269,
    V270,
    V271,
    V272,
    V273,
    V274,
    V275,
    V276,
    V277,
    V278,
    V279,
    V280,
    V281,
    V282,
    V283,
    V284,
    V285,
    V286,
    V287,
    V288,
    V289,
    V290,
    V291,
    V292,
    V293,
    V294,
    V295,
    V296,
    V297,
    V298,
    V299,
    V300,
    V301,
    V302,
    V303,
    V304,
    V305,
    V306,
    V307,
    V308,
    V309,
    V310,
    V311,
    V312,
    V313,
    V314,
    V315,
    V316,
    V317,
    V318,
    V319,
    V320,
    V321,
    V322,
    V323,
    V324,
    V325,
    V326,
    V327,
    V328,
    V329,
    V330,
    V331,
    V332,
    V333,
    V334,
    V335,
    V336,
    V337,
    V338,
    V339,
    V340,
    V341,
    V342,
    V343,
    V344,
    V345,
    V346,
    V347,
    V348,
    V349,
    V350,
    V351,
    V352(Vec<String>),
    V353,
    V354,
    V355,
    V356,
    V357,
    V358,
    V359,
    V360,
    V361,
    V362,
    V363,
    V364,
    V365,
    V366,
    V367(String),
    V368,
    V369,
    V370,
    V371,
    V372,
    V373,
    V374,
    V375,
    V376,
    V377,
    V378,
    V379,
    V380,
    V381(String),
    V382,
    V383,
    V384,
    V385,
    V386,
    V387,
    V388,
    V389,
    V390,
    V391,
    V392(Option<String>),
    V393,
    V394,
    V395,
    V396,
    V397,
    V398,
    V399,
    V400,
    V401,
    V402,
    V403,
    V404,
    V405,
    V406,
    V407,
    V408,
    V409,
    V410,
    V411,
    V412,
    V413,
    V414,
    V415,
    V416,
    V417,
}
// ---- stand-ins for non-generic `l1` functions reached through the GOT
use std::hint::black_box;
#[inline(never)]
#[track_caller]
pub fn overflow(kind: u32) {
    black_box((kind, std::panic::Location::caller()));
}
impl std::fmt::Debug for ApiError {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("e")
    }
}
pub mod model {
    use super::{overflow, ApiError};
    use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
    use std::hint::black_box;
    use std::num::NonZeroU32;
    use std::ops::Bound;

    pub type Address = [u8; 20];
    pub const fn pow10() -> [f64; 256] {
        let mut t = [1.0; 256];
        let mut i = 1;
        while i < 256 {
            t[i] = t[i - 1] * 10.0;
            i += 1
        }
        t
    }
    pub const POW10: [f64; 256] = pow10();
    #[inline]
    pub fn pow(e: u8) -> f64 {
        POW10[usize::from(e)]
    }

    #[derive(Clone, Copy, PartialEq)]
    #[repr(u32)]
    pub enum Kind {
        Cross,
        Isolated,
        Other,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Leverage<R> {
        pub kind: Kind,
        pub value: NonZeroU32,
        pub raw_usd: R,
    }
    #[repr(C)]
    pub struct Position {
        pub leverage: Leverage<i64>,
        pub szi: i64,
        pub funding: Funding<i64>,
        pub entry: u64,
        pub table: u32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Funding<T> {
        pub all_time: T,
        pub since_open: T,
        pub since_change: T,
    }

    #[repr(C)]
    pub struct Meta {
        pub name: String,
        pub pad: [u8; 5],
        pub sz_decimals: u8,
        pub pad2: [u8; 2],
    }
    #[repr(C)]
    pub struct Dex {
        pub universe: Vec<Meta>,
        pub a: [u64; 7],
        pub index: usize,
        pub b: [u64; 30],
        pub oracle: Vec<Ctx>,
        pub c: [u64; 118],
    }
    #[repr(C)]
    pub struct Ctx {
        pub a: [u64; 4],
        pub mark: u64,
        pub b: [u64; 7],
    }
    #[repr(C)]
    pub struct State {
        pub a: [u64; 614],
        pub dexes: Vec<Dex>,
        pub b: [u64; 3],
    }

    pub enum SortedMap<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    pub enum Entry<'a, K, V> {
        Vacant(&'a mut SortedMap<K, V>, usize, K),
        Occupied(&'a mut SortedMap<K, V>, usize, K),
    }
    pub enum RangeIter<'a, K, V> {
        Empty,
        Small(vec_deque::Iter<'a, (K, V)>),
        Large(btree_map::Range<'a, K, V>),
    }
    impl<'a, K, V> Iterator for RangeIter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Empty => None,
                Self::Small(i) => i.next().map(|(k, v)| (k, v)),
                Self::Large(i) => i.next(),
            }
        }
    }
    impl<'a, K, V> DoubleEndedIterator for RangeIter<'a, K, V> {
        fn next_back(&mut self) -> Option<Self::Item> {
            match self {
                Self::Empty => None,
                Self::Small(i) => i.next_back().map(|(k, v)| (k, v)),
                Self::Large(i) => i.next_back(),
            }
        }
    }
    impl<K: Ord + Copy, V> SortedMap<K, V> {
        #[inline]
        pub fn get_or_insert_with<F: FnOnce() -> V>(&mut self, key: K, f: F) -> &mut V {
            self.entry(key).or_insert_with(f)
        }
        #[inline(never)]
        pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
            black_box(&key);
            if black_box(true) {
                Entry::Vacant(self, 0, key)
            } else {
                Entry::Occupied(self, 1, key)
            }
        }
        #[inline(always)]
        fn bulk(n: &mut [u64; 8]) {
            let n = black_box(n);
            let mut i = 0;
            while black_box(i) < 8 {
                n[i] = n[i].wrapping_mul(n[(i + 1) % 8]) ^ black_box(i as u64);
                i += 1
            }
            let n = black_box(n);
            n[0] = black_box(n[1])
                .wrapping_add(black_box(n[2]))
                .wrapping_mul(black_box(n[3]));
            n[4] = black_box(n[5]) ^ black_box(n[6]);
            let n = black_box(n);
            n[0] = black_box(n[1])
                .wrapping_add(black_box(n[2]))
                .wrapping_mul(black_box(n[3]));
            n[4] = black_box(n[5]) ^ black_box(n[6]);
            let n = black_box(n);
            n[0] = black_box(n[1])
                .wrapping_add(black_box(n[2]))
                .wrapping_mul(black_box(n[3]));
            n[4] = black_box(n[5]) ^ black_box(n[6]);
            let n = black_box(n);
            n[0] = black_box(n[1])
                .wrapping_add(black_box(n[2]))
                .wrapping_mul(black_box(n[3]));
            n[4] = black_box(n[5]) ^ black_box(n[6]);
        }
        pub fn range(&self, b: (Bound<K>, Bound<K>)) -> RangeIter<'_, K, V> {
            Self::bulk(&mut black_box([1; 8]));
            match self {
                Self::Small(v) => {
                    let n = black_box(v.len());
                    if n == 7 {
                        RangeIter::Empty
                    } else {
                        RangeIter::Small(v.range(..n))
                    }
                }
                Self::Large(m) => RangeIter::Large(m.range(b)),
            }
        }
    }
    impl<'a, K: Ord + Copy, V> Entry<'a, K, V> {
        #[inline(never)]
        pub fn or_insert_with<F: FnOnce() -> V>(self, f: F) -> &'a mut V {
            match self {
                Entry::Vacant(SortedMap::Small(m), i, k) => {
                    let v = f();
                    m.insert(i, (k, v));
                    &mut m[i].1
                }
                Entry::Occupied(SortedMap::Small(m), i, _) => &mut m[i].1,
                Entry::Vacant(SortedMap::Large(m), _, k)
                | Entry::Occupied(SortedMap::Large(m), _, k) => m.entry(k).or_insert_with(f),
            }
        }
    }
    pub use super::margin::{Tier, Tiers};

    impl State {
        #[inline(never)]
        pub fn account_value(&self, user: Address, dex: usize) -> i64 {
            black_box((self, &user, dex));
            1
        }
        #[inline]
        pub fn dex(&self, dex: usize) -> Result<&Dex, ApiError> {
            self.dexes.get(dex).ok_or(ApiError::V342)
        }
    }
    impl Dex {
        #[inline]
        pub fn meta(&self, asset: usize) -> Option<&Meta> {
            let dex = asset / 10_000;
            if dex == self.index {
                self.universe.get(asset % 10_000)
            } else {
                None
            }
        }
        #[inline]
        pub fn mark(&self, asset: usize) -> u64 {
            self.oracle[asset % 10_000].mark
        }
    }
    /// One expansion supplies both operations, so they share one panic location.
    macro_rules! saturating_ops {
        () => {
            #[inline]
            pub fn sub(a: i64, b: i64) -> i64 {
                match a.checked_sub(b) {
                    Some(v) => v,
                    None => {
                        overflow(0);
                        a.saturating_sub(b)
                    }
                }
            }
            #[inline]
            pub fn add_assign(x: &mut i64, b: i64) {
                match x.checked_add(b) {
                    Some(v) => *x = v,
                    None => {
                        overflow(0);
                        *x = x.saturating_add(b)
                    }
                }
            }
        };
    }
    saturating_ops!();
    #[inline]
    pub fn add(a: i64, b: i64) -> i64 {
        {
            let mut x = a;
            add_assign(&mut x, b);
            x
        }
    }
    #[inline(never)]
    pub fn liquidation(
        p: &Position,
        asset: usize,
        user: Address,
        dex: &Dex,
        account: i64,
        ntl: i64,
    ) -> Option<f64> {
        black_box((p, asset, &user, dex, account, ntl));
        black_box(None)
    }
    #[inline(never)]
    pub fn tiers(dex: &Dex, table: u32) -> Tiers<'_> {
        black_box((dex, table));
        black_box(None).unwrap()
    }
}
pub mod perp_meta {
    use super::model::Dex;
    impl Dex {
        pub fn sz_decimals(&self, asset: usize) -> u8 {
            self.meta(asset).unwrap().sz_decimals
        }
        pub fn px_decimals(&self, asset: usize) -> u8 {
            6 - self.sz_decimals(asset)
        }
    }
}
pub mod szm {
    use super::model::*;
    pub fn sz_float(szi: i64, dex: &Dex, asset: usize) -> f64 {
        if szi == 0 {
            0.0
        } else {
            let decimals = dex.sz_decimals(asset);
            szi as f64 / pow(decimals)
        }
    }
}
pub mod pxm {
    use super::model::*;
    pub fn is_zero<T: Default + PartialEq>(x: T) -> bool {
        x == T::default()
    }
    pub struct Px(pub u64);
    impl Px {
        pub fn to_f64(self, dex: &Dex, asset: usize) -> f64 {
            self.0 as f64 / pow(dex.px_decimals(asset))
        }
    }
    #[inline]
    fn average(entry: u64, szi: i64) -> Option<u64> {
        let abs = szi.unsigned_abs();
        if abs == 0 || entry < abs {
            return None;
        }
        let q = entry / abs;
        if q == 0 {
            None
        } else {
            Some(q)
        }
    }
    pub fn entry_px(entry: u64, szi: i64, dex: &Dex, asset: usize) -> Option<f64> {
        if entry == 0 {
            None
        } else {
            average(entry, szi).map(|q| Px(q).to_f64(dex, asset))
        }
    }
}
pub mod margin {
    use super::model::SortedMap;
    pub struct Tier {
        pub a: [u64; 3],
        pub max_leverage: u8,
    }
    #[repr(C)]
    pub struct Tiers<'a> {
        pub a: u64,
        pub b: u64,
        pub map: &'a SortedMap<u64, Tier>,
    }
    use std::ops::Bound;
    impl Tiers<'_> {
        pub fn max_leverage(&self, szi: i64, mark: u64) -> u8 {
            let upper = match mark.checked_mul(szi.unsigned_abs()) {
                Some(v) if v < i64::MAX as u64 => Bound::Included(v),
                _ => Bound::Unbounded,
            };
            let Some((_, t)) = self.map.range((Bound::Unbounded, upper)).next_back() else {
                return 50;
            };
            t.max_leverage
        }
    }
}
pub mod other {
    use super::model::{RangeIter, Tier};
    use std::collections::btree_map;
    pub fn last_one(m: &mut btree_map::Range<'_, u64, Tier>) -> u64 {
        let mut n = 0;
        while let Some((k, v)) = m.next_back() {
            n ^= *k ^ v.a[0]
        }
        n ^ m.next_back().map_or(0, |x| *x.0) ^ m.next_back().map_or(0, |x| *x.0)
    }
    pub fn last_two(m: &mut RangeIter<'_, u64, Tier>) -> u64 {
        let mut n = 0;
        while let Some((k, v)) = m.next_back() {
            n ^= *k ^ v.a[0]
        }
        n ^ m.next_back().map_or(0, |x| *x.0)
    }
    #[inline(never)]
    pub fn filler<const I: usize>(v: &mut [u64; 8]) -> u64 {
        let mut t = I as u64;
        for (k, x) in v.iter_mut().enumerate() {
            *x = x.rotate_left(5).wrapping_mul(t | 1).wrapping_add(k as u64);
            if *x % 7 == I as u64 {
                t ^= *x
            } else if *x % 11 == 3 {
                t = t.wrapping_sub(*x)
            } else {
                t = t.rotate_right(3)
            }
        }
        t
    }
    pub fn fill(v: &mut [u64; 8]) -> u64 {
        let mut n = 0;
        n ^= filler::<0>(v);
        n ^= filler::<1>(v);
        n ^= filler::<2>(v);
        n ^= filler::<3>(v);
        n ^= filler::<4>(v);
        n ^= filler::<5>(v);
        n ^= filler::<6>(v);
        n ^= filler::<7>(v);
        n ^= filler::<8>(v);
        n ^= filler::<9>(v);
        n ^= filler::<10>(v);
        n ^= filler::<11>(v);
        n ^= filler::<12>(v);
        n ^= filler::<13>(v);
        n ^= filler::<14>(v);
        n ^= filler::<15>(v);
        n ^= filler::<16>(v);
        n ^= filler::<17>(v);
        n ^= filler::<18>(v);
        n ^= filler::<19>(v);
        n ^= filler::<20>(v);
        n ^= filler::<21>(v);
        n ^= filler::<22>(v);
        n ^= filler::<23>(v);
        n ^= filler::<24>(v);
        n ^= filler::<25>(v);
        n ^= filler::<26>(v);
        n ^= filler::<27>(v);
        n ^= filler::<28>(v);
        n ^= filler::<29>(v);
        n ^= filler::<30>(v);
        n ^= filler::<31>(v);
        n ^= filler::<32>(v);
        n ^= filler::<33>(v);
        n ^= filler::<34>(v);
        n ^= filler::<35>(v);
        n ^= filler::<36>(v);
        n ^= filler::<37>(v);
        n ^= filler::<38>(v);
        n ^= filler::<39>(v);
        n
    }
}
