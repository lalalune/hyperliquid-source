//! `L1Map::from_iter` instances of node 115 (`base/src/l1_map`): collect the pairs, stable sort by
//! key, keep the last pair of equal keys, then store at most 64 pairs in a VecDeque and more in a
//! BTreeMap. The map algorithm is the one recovered in RE-008-node115-staking-identity-batch-25.
//! Keys, values and iterators are layout representatives; all names are ours.

#![allow(dead_code)]

use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::marker::PhantomData;

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

fn flags(layout: Layout) -> i32 {
    let natural = layout.align() <= 16 && layout.align() <= layout.size();
    if natural {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}

struct Jemalloc;

unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let f = flags(layout);
        if f == 0 {
            unsafe { _rjem_malloc(layout.size()) }
        } else {
            unsafe { _rjem_mallocx(layout.size(), f) }
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), flags(layout)) }
    }
}

#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Key32([u8; 32]);

#[derive(Clone, Copy, Eq, PartialOrd, Ord)]
pub struct Hash16([u8; 16]);

// The node compares this key as a byte slice (a 16-byte memcmp), not as one 128-bit integer.
impl PartialEq for Hash16 {
    fn eq(&self, other: &Hash16) -> bool {
        self.0[..] == other.0[..]
    }
}

pub struct Droppy<const N: usize>([u64; N]);
impl<const N: usize> Drop for Droppy<N> {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
    }
}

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
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut vec: Vec<(K, V)> = iter.into_iter().collect();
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

// An opaque iterator of N words; `next` stays out of line like the node iterators passed by pointer.
pub struct Words<const N: usize, T>([usize; N], PhantomData<T>);
impl<const N: usize, T> Iterator for Words<N, T> {
    type Item = T;
    #[inline(never)]
    fn next(&mut self) -> Option<T> {
        black_box(self);
        black_box(None)
    }
}

macro_rules! instance {
    ($call:ident, $pointer:ident, $words:literal, $key:ty, $value:ty) => {
        #[unsafe(no_mangle)]
        pub fn $call(it: Words<$words, ($key, $value)>) -> L1Map<$key, $value> {
            L1Map::from_iter(it)
        }
        #[unsafe(no_mangle)]
        pub static $pointer: fn(Words<$words, ($key, $value)>) -> L1Map<$key, $value> =
            <L1Map<$key, $value> as FromIterator<($key, $value)>>::from_iter;
    };
}

instance!(addr_u64_w9, ADDR_U64_W9, 9, Address, u64);
instance!(addr_u64_w10, ADDR_U64_W10, 10, Address, u64);
instance!(addr_u64_w11, ADDR_U64_W11, 11, Address, u64);
instance!(u64_u64_w4, U64_U64_W4, 4, u64, u64);
instance!(u64_u64_w10, U64_U64_W10, 10, u64, u64);
instance!(u64_bool_w11, U64_BOOL_W11, 11, u64, bool);
instance!(u64_16_w1, U64_16_W1, 1, u64, [u64; 2]);
instance!(u64_16_w5, U64_16_W5, 5, u64, [u64; 2]);
instance!(u64_24_w6, U64_24_W6, 6, u64, [u64; 3]);
instance!(addr_16_w11, ADDR_16_W11, 11, Address, [u64; 2]);
instance!(addr_80_w11, ADDR_80_W11, 11, Address, [u64; 10]);
instance!(key32_16_w10, KEY32_16_W10, 10, Key32, [u64; 2]);
instance!(text_16_w10, TEXT_16_W10, 10, Box<str>, [u64; 2]);
instance!(text_24_w11, TEXT_24_W11, 11, Box<str>, [u64; 3]);
instance!(u64_drop_w9, U64_DROP_W9, 9, u64, Droppy<27>);

// Borrowing instances: the iterator is a mapped slice iterator and the pairs are references.
#[repr(C)]
pub struct KeyLast<const N: usize, K> {
    value: [u64; N],
    key: K,
}
#[repr(C)]
pub struct KeyFirst {
    key: Hash16,
    gap: u64,
    value: u64,
}
#[repr(C)]
pub struct KeyMiddle {
    gap: u64,
    key: u64,
    value: u64,
}

#[unsafe(no_mangle)]
pub fn ref_key_last_32(rows: &'static [KeyLast<3, u64>]) -> L1Map<&'static u64, &'static [u64; 3]> {
    rows.iter().map(|row| (&row.key, &row.value)).collect()
}

#[unsafe(no_mangle)]
pub fn ref_key_last_160(
    rows: &'static [KeyLast<17, Address>],
) -> L1Map<&'static Address, &'static [u64; 17]> {
    rows.iter().map(|row| (&row.key, &row.value)).collect()
}

#[unsafe(no_mangle)]
pub fn ref_key_first_32(rows: &'static [KeyFirst]) -> L1Map<&'static Hash16, &'static u64> {
    rows.iter().map(|row| (&row.key, &row.value)).collect()
}

#[unsafe(no_mangle)]
pub fn ref_key_middle_24(rows: &'static [KeyMiddle]) -> L1Map<&'static u64, &'static u64> {
    rows.iter().map(|row| (&row.key, &row.value)).collect()
}

/// Keeps every instance reachable from the linked executable.
pub fn keep() -> usize {
    let mut s = 0;
    s ^= black_box(addr_u64_w9 as *const () as usize);
    s ^= black_box(addr_u64_w10 as *const () as usize);
    s ^= black_box(addr_u64_w11 as *const () as usize);
    s ^= black_box(u64_u64_w4 as *const () as usize);
    s ^= black_box(u64_u64_w10 as *const () as usize);
    s ^= black_box(u64_bool_w11 as *const () as usize);
    s ^= black_box(u64_16_w1 as *const () as usize);
    s ^= black_box(u64_16_w5 as *const () as usize);
    s ^= black_box(u64_24_w6 as *const () as usize);
    s ^= black_box(addr_16_w11 as *const () as usize);
    s ^= black_box(addr_80_w11 as *const () as usize);
    s ^= black_box(key32_16_w10 as *const () as usize);
    s ^= black_box(text_16_w10 as *const () as usize);
    s ^= black_box(text_24_w11 as *const () as usize);
    s ^= black_box(u64_drop_w9 as *const () as usize);
    s ^= black_box(ref_key_last_32 as *const () as usize);
    s ^= black_box(ref_key_last_160 as *const () as usize);
    s ^= black_box(ref_key_first_32 as *const () as usize);
    s ^= black_box(ref_key_middle_24 as *const () as usize);
    s ^= black_box(ADDR_U64_W9 as usize);
    s ^= black_box(ADDR_U64_W10 as usize);
    s ^= black_box(ADDR_U64_W11 as usize);
    s ^= black_box(U64_U64_W4 as usize);
    s ^= black_box(U64_U64_W10 as usize);
    s ^= black_box(U64_BOOL_W11 as usize);
    s ^= black_box(U64_16_W1 as usize);
    s ^= black_box(U64_16_W5 as usize);
    s ^= black_box(U64_24_W6 as usize);
    s ^= black_box(ADDR_16_W11 as usize);
    s ^= black_box(ADDR_80_W11 as usize);
    s ^= black_box(KEY32_16_W10 as usize);
    s ^= black_box(TEXT_16_W10 as usize);
    s ^= black_box(TEXT_24_W11 as usize);
    s ^= black_box(U64_DROP_W9 as usize);
    s ^= black_box(try_u64_bool_w10 as *const () as usize);
    s
}

// A one-byte value, kept apart from the plain bool instance above so the two from_iter copies get distinct symbols.
pub struct Flag(pub bool);

// Stand-in error: an enum with 418 variants (so the first free niche of its u16 tag is 0x1a2), 0x70 bytes,
// 16-byte aligned, with out-of-line drop glue.
pub enum Error {
    K0(u128, Droppy<10>),
    K1(u16),
    K2(Droppy<1>),
    K3(Droppy<2>),
    K4(Droppy<3>),
    K5(Droppy<4>),
    K6(Droppy<5>),
    K7,
    K8,
    K9,
    K10,
    K11,
    K12,
    K13,
    K14,
    K15,
    K16,
    K17,
    K18,
    K19,
    K20,
    K21,
    K22,
    K23,
    K24,
    K25,
    K26,
    K27,
    K28,
    K29,
    K30,
    K31,
    K32,
    K33,
    K34,
    K35,
    K36,
    K37,
    K38,
    K39,
    K40,
    K41,
    K42,
    K43,
    K44,
    K45,
    K46,
    K47,
    K48,
    K49,
    K50,
    K51,
    K52,
    K53,
    K54,
    K55,
    K56,
    K57,
    K58,
    K59,
    K60,
    K61,
    K62,
    K63,
    K64,
    K65,
    K66,
    K67,
    K68,
    K69,
    K70,
    K71,
    K72,
    K73,
    K74,
    K75,
    K76,
    K77,
    K78,
    K79,
    K80,
    K81,
    K82,
    K83,
    K84,
    K85,
    K86,
    K87,
    K88,
    K89,
    K90,
    K91,
    K92,
    K93,
    K94,
    K95,
    K96,
    K97,
    K98,
    K99,
    K100,
    K101,
    K102,
    K103,
    K104,
    K105,
    K106,
    K107,
    K108,
    K109,
    K110,
    K111,
    K112,
    K113,
    K114,
    K115,
    K116,
    K117,
    K118,
    K119,
    K120,
    K121,
    K122,
    K123,
    K124,
    K125,
    K126,
    K127,
    K128,
    K129,
    K130,
    K131,
    K132,
    K133,
    K134,
    K135,
    K136,
    K137,
    K138,
    K139,
    K140,
    K141,
    K142,
    K143,
    K144,
    K145,
    K146,
    K147,
    K148,
    K149,
    K150,
    K151,
    K152,
    K153,
    K154,
    K155,
    K156,
    K157,
    K158,
    K159,
    K160,
    K161,
    K162,
    K163,
    K164,
    K165,
    K166,
    K167,
    K168,
    K169,
    K170,
    K171,
    K172,
    K173,
    K174,
    K175,
    K176,
    K177,
    K178,
    K179,
    K180,
    K181,
    K182,
    K183,
    K184,
    K185,
    K186,
    K187,
    K188,
    K189,
    K190,
    K191,
    K192,
    K193,
    K194,
    K195,
    K196,
    K197,
    K198,
    K199,
    K200,
    K201,
    K202,
    K203,
    K204,
    K205,
    K206,
    K207,
    K208,
    K209,
    K210,
    K211,
    K212,
    K213,
    K214,
    K215,
    K216,
    K217,
    K218,
    K219,
    K220,
    K221,
    K222,
    K223,
    K224,
    K225,
    K226,
    K227,
    K228,
    K229,
    K230,
    K231,
    K232,
    K233,
    K234,
    K235,
    K236,
    K237,
    K238,
    K239,
    K240,
    K241,
    K242,
    K243,
    K244,
    K245,
    K246,
    K247,
    K248,
    K249,
    K250,
    K251,
    K252,
    K253,
    K254,
    K255,
    K256,
    K257,
    K258,
    K259,
    K260,
    K261,
    K262,
    K263,
    K264,
    K265,
    K266,
    K267,
    K268,
    K269,
    K270,
    K271,
    K272,
    K273,
    K274,
    K275,
    K276,
    K277,
    K278,
    K279,
    K280,
    K281,
    K282,
    K283,
    K284,
    K285,
    K286,
    K287,
    K288,
    K289,
    K290,
    K291,
    K292,
    K293,
    K294,
    K295,
    K296,
    K297,
    K298,
    K299,
    K300,
    K301,
    K302,
    K303,
    K304,
    K305,
    K306,
    K307,
    K308,
    K309,
    K310,
    K311,
    K312,
    K313,
    K314,
    K315,
    K316,
    K317,
    K318,
    K319,
    K320,
    K321,
    K322,
    K323,
    K324,
    K325,
    K326,
    K327,
    K328,
    K329,
    K330,
    K331,
    K332,
    K333,
    K334,
    K335,
    K336,
    K337,
    K338,
    K339,
    K340,
    K341,
    K342,
    K343,
    K344,
    K345,
    K346,
    K347,
    K348,
    K349,
    K350,
    K351,
    K352,
    K353,
    K354,
    K355,
    K356,
    K357,
    K358,
    K359,
    K360,
    K361,
    K362,
    K363,
    K364,
    K365,
    K366,
    K367,
    K368,
    K369,
    K370,
    K371,
    K372,
    K373,
    K374,
    K375,
    K376,
    K377,
    K378,
    K379,
    K380,
    K381,
    K382,
    K383,
    K384,
    K385,
    K386,
    K387,
    K388,
    K389,
    K390,
    K391,
    K392,
    K393,
    K394,
    K395,
    K396,
    K397,
    K398,
    K399,
    K400,
    K401,
    K402,
    K403,
    K404,
    K405,
    K406,
    K407,
    K408,
    K409,
    K410,
    K411,
    K412,
    K413,
    K414,
    K415,
    K416,
    K417,
}

// An opaque ten-word iterator that holds a reference; its next stays out of line.
pub struct Wide<T>(&'static u8, [usize; 9], PhantomData<T>);
impl<T> Iterator for Wide<T> {
    type Item = T;
    #[inline(never)]
    fn next(&mut self) -> Option<T> {
        black_box(self);
        black_box(None)
    }
}

#[unsafe(no_mangle)]
pub fn try_u64_bool_w10(it: Wide<Result<(u64, Flag), Error>>) -> Result<L1Map<u64, Flag>, Error> {
    it.collect()
}

fn main() { std::process::exit(keep() as i32); }
