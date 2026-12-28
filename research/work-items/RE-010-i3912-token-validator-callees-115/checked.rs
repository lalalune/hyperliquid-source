use std::collections::{btree_map, vec_deque};
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Clone, Copy, Ord, PartialOrd, Eq, PartialEq)]
struct RawToken(u64);
type Original = L1Map<RawToken, bool>;
type Row = (RawToken, bool);
enum Rows {
    Tree(btree_map::IntoIter<RawToken, bool>),
    Ring(vec_deque::IntoIter<Row>),
}
impl Iterator for Rows {
    type Item = Row;
    fn next(&mut self) -> Option<Row> {
        match self {
            Rows::Tree(i) => i.next(),
            Rows::Ring(i) => i.next(),
        }
    }
}
#[repr(C)]
struct Bounds {
    prefix: [u64; 16],
    other: Option<u64>,
    rest: [u64; 5],
    limit: u64,
}
// Layout adapted from the MIT RE-010-i3919-exchange-l1map-try-collect probe.
// E250 may leave its detail unwritten. E344 writes only the length at +32.
// Other arms model layout and drop behavior only.
#[rustfmt::skip]
pub enum E { V0(u128, [u64; 10]), V1(Box<dyn std::fmt::Debug>, String, String, Vec<String>), V2([u8; 110]), E003,E004,E005,E006,E007,E008,E009,E010,E011,E012,E013,E014,E015,E016,E017,E018,E019,E020,E021,E022,E023,E024,E025,E026,E027,E028,E029,E030,E031,E032,E033,E034,E035,E036,E037,E038,E039,E040,E041,E042,E043,E044,E045,E046,E047,E048,E049,E050,E051,E052,E053,E054,E055,E056,E057,E058,E059,E060,E061,E062,E063,E064,E065,E066,E067,E068,E069,E070,E071,E072,E073,E074,E075,E076,E077,E078,E079,E080,E081,E082,E083,E084,E085,E086,E087,E088,E089,E090,E091,E092,E093,E094,E095,E096,E097,E098,E099,E100,E101,E102,E103,E104,E105,E106,E107,E108,E109,E110,E111,E112,E113,E114,E115,E116,E117,E118,E119,E120,E121,E122,E123,E124,E125,E126,E127,E128,E129,E130,E131,E132,E133,E134,E135,E136,E137,E138,E139,E140,E141,E142,E143,E144,E145,E146,E147,E148,E149,E150,E151,E152,E153,E154,E155,E156,E157,E158,E159,E160,E161,E162,E163,E164,E165,E166,E167,E168,E169,E170,E171,E172,E173,E174,E175,E176,E177,E178,E179,E180,E181,E182,E183,E184,E185,E186,E187,E188,E189,E190,E191,E192,E193,E194,E195,E196,E197,E198,E199,E200,E201,E202,E203,E204,E205,E206,E207,E208,E209,E210,E211,E212,E213,E214,E215,E216,E217,E218,E219,E220,E221,E222,E223,E224,E225,E226,E227,E228,E229,E230,E231,E232,E233,E234,E235,E236,E237,E238,E239,E240,E241,E242,E243,E244,E245,E246,E247,E248,E249,E250(std::mem::MaybeUninit<u64>),E251,E252,E253,E254,E255,E256,E257,E258,E259,E260,E261,E262,E263,E264,E265,E266,E267,E268,E269,E270,E271,E272,E273,E274,E275,E276,E277,E278,E279,E280,E281,E282,E283,E284,E285,E286,E287,E288,E289,E290,E291,E292,E293,E294,E295,E296,E297,E298,E299,E300,E301,E302,E303,E304,E305,E306,E307,E308,E309,E310,E311,E312,E313,E314,E315,E316,E317,E318,E319,E320,E321,E322,E323,E324,E325,E326,E327,E328,E329,E330,E331,E332,E333,E334,E335,E336,E337,E338,E339,E340,E341,E342,E343,E344([std::mem::MaybeUninit<u64>;3],u64),E345,E346,E347,E348,E349,E350,E351,E352,E353,E354,E355,E356,E357,E358,E359,E360,E361,E362,E363,E364,E365,E366,E367,E368,E369,E370,E371,E372,E373,E374,E375,E376,E377,E378,E379,E380,E381,E382,E383,E384,E385,E386,E387,E388,E389,E390,E391,E392,E393,E394,E395,E396,E397,E398,E399,E400,E401,E402,E403,E404,E405,E406,E407,E408,E409,E410,E411,E412,E413,E414,E415,E416,E417 }

use std::collections::{BTreeMap, VecDeque};
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline(always)]
    fn from_sorted_vec(vec: Vec<(K, V)>) -> Self {
        if vec.len() > 64 {
            Self::Large(vec.into_iter().collect())
        } else {
            let mut d = VecDeque::from(vec);
            d.shrink_to_fit();
            Self::Small(d)
        }
    }
}

impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    #[cfg_attr(split, inline(always))]
    #[cfg_attr(not(split), inline(never))]
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        Self::from_vec(iter.into_iter().collect())
    }
}

impl<K: Ord, V> L1Map<K, V> {
    #[cfg_attr(split, inline(never))]
    #[cfg_attr(not(split), inline(always))]
    fn from_vec(mut vec: Vec<(K, V)>) -> Self {
        vec.sort_by(|(a, _), (b, _)| a.cmp(b));
        vec.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });
        Self::from_sorted_vec(vec)
    }
}

type Map = L1Map<u64, bool>;
impl Map {
    #[inline(always)]
    fn contains(&self, k: &u64) -> bool {
        match self {
            Self::Small(m) => m.binary_search_by(|(key, _)| key.cmp(k)).is_ok(),
            Self::Large(m) => m.contains_key(k),
        }
    }
}
impl Original {
    fn len(&self) -> usize {
        match self {
            Self::Small(m) => m.len(),
            Self::Large(m) => m.len(),
        }
    }
    fn rows(self) -> Rows {
        match self {
            Self::Small(m) => Rows::Ring(m.into_iter()),
            Self::Large(m) => Rows::Tree(m.into_iter()),
        }
    }
}
#[inline(always)]
fn collect(it: impl Iterator<Item = Result<(u64, bool), E>>) -> Result<Map, E> {
    it.collect()
}
#[inline(always)]
fn validate(rows: Original) -> Result<Original, E> {
    let n = rows.len();
    if n > 10 {
        Err(E::E344([std::mem::MaybeUninit::uninit(); 3], n as u64))
    } else {
        Ok(rows)
    }
}
struct Input(Original);
#[inline(never)]
fn checked(Input(rows): Input, b: &Bounds) -> Result<Map, E> {
    let rows = validate(rows)?;
    let map: Map = collect(rows.rows().map(|(RawToken(key), flag)| {
        if key < b.limit {
            Ok((key, flag))
        } else {
            Err(E::E250(std::mem::MaybeUninit::new(key)))
        }
    }))?;
    if map.contains(&0) {
        return Err(E::E250(std::mem::MaybeUninit::uninit()));
    }
    if let Some(k) = b.other {
        if map.contains(&k) {
            return Err(E::E250(std::mem::MaybeUninit::uninit()));
        }
    }
    Ok(map)
}
fn main() {
    std::hint::black_box(checked as *const ());
    std::hint::black_box(std::mem::drop::<std::collections::BTreeMap<u64, bool>> as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn representation() {
        assert_eq!(offset_of!(Bounds, other), 0x80);
        assert_eq!(offset_of!(Bounds, limit), 0xb8);
        assert_eq!(size_of::<Row>(), 16);
        assert_eq!(size_of::<Map>(), 32);
        assert_eq!(size_of::<Original>(), 32);
        assert_eq!(size_of::<Rows>(), 72);
        assert_eq!((size_of::<E>(), align_of::<E>()), (112, 16));
        assert_eq!(size_of::<Result<Map, E>>(), 112);
    }

    fn check(tree: bool, rows: &[(u64, bool)], other: Option<u64>, limit: u64, expected: u16) {
        let input = rows.iter().map(|&(k, v)| (RawToken(k), v));
        let input = if tree {
            Original::Large(input.collect())
        } else {
            Original::Small(input.collect())
        };
        let bounds = Bounds {
            prefix: [0; 16],
            other,
            rest: [0; 5],
            limit,
        };
        match checked(Input(input), &bounds) {
            Ok(Map::Small(result)) => {
                assert_eq!(expected, 0x1a2);
                assert!(result.iter().eq(rows));
            }
            Err(E::E344(_, length)) => {
                assert_eq!(expected, 0x158);
                assert_eq!(length as usize, rows.len());
            }
            // A reserved key leaves the detail uninitialized. Never read it here.
            Err(E::E250(_)) => assert_eq!(expected, 0xfa),
            _ => panic!("unexpected result"),
        }
    }

    #[test]
    fn length_before_bounds() {
        let mut rows: Vec<_> = (1..=10).map(|k| (k, k % 2 == 0)).collect();
        for tree in [false, true] {
            check(tree, &[], None, 0, 0x1a2);
            check(tree, &rows, None, 11, 0x1a2);
            check(tree, &rows, None, 10, 0xfa);
            rows.push((u64::MAX, false));
            check(tree, &rows, Some(1), 0, 0x158);
            rows.pop();
        }
    }

    #[test]
    fn both_storage_forms_and_flags() {
        for tree in [false, true] {
            for flag in [false, true] {
                check(tree, &[(0, flag)], None, 2, 0xfa);
                check(tree, &[(1, flag)], Some(1), 2, 0xfa);
                check(tree, &[(1, flag)], Some(2), 2, 0x1a2);
                check(tree, &[(u64::MAX - 1, flag)], None, u64::MAX, 0x1a2);
                check(tree, &[(u64::MAX, flag)], None, u64::MAX, 0xfa);
            }
        }
    }
}
