//! Vec::retain body of node 115 at 0x3d98540 (RE-008-node115-abci-vec-retain).
//!
//! Layout-equivalent model of the element: 0x148-byte rows of 16 Copy bytes followed by an enum E
//! (0x138 B) whose variant index sits in a niche of the u64 at E+0 (values from 0x86; the dataful
//! variant is index 20). retain keeps variants 57 and 71 and drops the rest out of line with
//! drop_in_place::<E>, which can unwind (Box<dyn Fn()> in V3). drop_one and drop_vec are further
//! users of drop_in_place::<E> so that it stays out of line. All type, variant and field names are ours.

use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

fn flags(layout: Layout) -> i32 {
    let natural = layout.align() <= 16 && layout.align() <= layout.size();
    if natural { 0 } else { layout.align().trailing_zeros() as i32 }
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

#[repr(u64)]
pub enum K {
    K0 = 0,
    K1 = 1,
    K2 = 2,
    K3 = 3,
    K4 = 4,
    K5 = 5,
    K6 = 6,
    K7 = 7,
    K8 = 8,
    K9 = 9,
    K10 = 10,
    K11 = 11,
    K12 = 12,
    K13 = 13,
    K14 = 14,
    K15 = 15,
    K16 = 16,
    K17 = 17,
    K18 = 18,
    K19 = 19,
    K20 = 20,
    K21 = 21,
    K22 = 22,
    K23 = 23,
    K24 = 24,
    K25 = 25,
    K26 = 26,
    K27 = 27,
    K28 = 28,
    K29 = 29,
    K30 = 30,
    K31 = 31,
    K32 = 32,
    K33 = 33,
    K34 = 34,
    K35 = 35,
    K36 = 36,
    K37 = 37,
    K38 = 38,
    K39 = 39,
    K40 = 40,
    K41 = 41,
    K42 = 42,
    K43 = 43,
    K44 = 44,
    K45 = 45,
    K46 = 46,
    K47 = 47,
    K48 = 48,
    K49 = 49,
    K50 = 50,
    K51 = 51,
    K52 = 52,
    K53 = 53,
    K54 = 54,
    K55 = 55,
    K56 = 56,
    K57 = 57,
    K58 = 58,
    K59 = 59,
    K60 = 60,
    K61 = 61,
    K62 = 62,
    K63 = 63,
    K64 = 64,
    K65 = 65,
    K66 = 66,
    K67 = 67,
    K68 = 68,
    K69 = 69,
    K70 = 70,
    K71 = 71,
    K72 = 72,
    K73 = 73,
    K74 = 74,
    K75 = 75,
    K76 = 76,
    K77 = 77,
    K78 = 78,
    K79 = 79,
    K80 = 80,
    K81 = 81,
    K82 = 82,
    K83 = 83,
    K84 = 84,
    K85 = 85,
    K86 = 86,
    K87 = 87,
    K88 = 88,
    K89 = 89,
    K90 = 90,
    K91 = 91,
    K92 = 92,
    K93 = 93,
    K94 = 94,
    K95 = 95,
    K96 = 96,
    K97 = 97,
    K98 = 98,
    K99 = 99,
    K100 = 100,
    K101 = 101,
    K102 = 102,
    K103 = 103,
    K104 = 104,
    K105 = 105,
    K106 = 106,
    K107 = 107,
    K108 = 108,
    K109 = 109,
    K110 = 110,
    K111 = 111,
    K112 = 112,
    K113 = 113,
    K114 = 114,
    K115 = 115,
    K116 = 116,
    K117 = 117,
    K118 = 118,
    K119 = 119,
    K120 = 120,
    K121 = 121,
    K122 = 122,
    K123 = 123,
    K124 = 124,
    K125 = 125,
    K126 = 126,
    K127 = 127,
    K128 = 128,
    K129 = 129,
    K130 = 130,
    K131 = 131,
    K132 = 132,
    K133 = 133,
}

#[repr(C)]
pub struct P {
    pub k: K,
    pub s: String,
    pub pad: [u64; 35],
}

pub enum E {
    V0(Vec<[u8; 1]>, String),
    V1(Vec<[u8; 2]>, String),
    V2(Vec<[u8; 3]>, String),
    V3(Box<dyn Fn()>),
    V4(Vec<[u8; 5]>, String),
    V5(Vec<[u8; 6]>, String),
    V6(Vec<[u8; 7]>, String),
    V7(Vec<[u8; 8]>, String),
    V8(Vec<[u8; 9]>, String),
    V9(Vec<[u8; 10]>, String),
    V10(Vec<[u8; 11]>, String),
    V11(Vec<[u8; 12]>, String),
    V12(Vec<[u8; 13]>, String),
    V13(Vec<[u8; 14]>, String),
    V14(Vec<[u8; 15]>, String),
    V15(Vec<[u8; 16]>, String),
    V16(Vec<[u8; 17]>, String),
    V17(Vec<[u8; 18]>, String),
    V18(Vec<[u8; 19]>, String),
    V19(Vec<[u8; 20]>, String),
    V20(P),
    V21(Vec<[u8; 22]>, String),
    V22(Vec<[u8; 23]>, String),
    V23(Vec<[u8; 24]>, String),
    V24(Vec<[u8; 25]>, String),
    V25(Vec<[u8; 26]>, String),
    V26(Vec<[u8; 27]>, String),
    V27(Vec<[u8; 28]>, String),
    V28(Vec<[u8; 29]>, String),
    V29(Vec<[u8; 30]>, String),
    V30(Vec<[u8; 31]>, String),
    V31(Vec<[u8; 32]>, String),
    V32(Vec<[u8; 33]>, String),
    V33(Vec<[u8; 34]>, String),
    V34(Vec<[u8; 35]>, String),
    V35(Vec<[u8; 36]>, String),
    V36(Vec<[u8; 37]>, String),
    V37(Vec<[u8; 38]>, String),
    V38(Vec<[u8; 39]>, String),
    V39(Vec<[u8; 40]>, String),
    V40(Vec<[u8; 41]>, String),
    V41(Vec<[u8; 42]>, String),
    V42(Vec<[u8; 43]>, String),
    V43(Vec<[u8; 44]>, String),
    V44(Vec<[u8; 45]>, String),
    V45(Vec<[u8; 46]>, String),
    V46(Vec<[u8; 47]>, String),
    V47(Vec<[u8; 48]>, String),
    V48(Vec<[u8; 49]>, String),
    V49(Vec<[u8; 50]>, String),
    V50(Vec<[u8; 51]>, String),
    V51(Vec<[u8; 52]>, String),
    V52(Vec<[u8; 53]>, String),
    V53(Vec<[u8; 54]>, String),
    V54(Vec<[u8; 55]>, String),
    V55(Vec<[u8; 56]>, String),
    V56(Vec<[u8; 57]>, String),
    V57(Vec<[u8; 58]>, String),
    V58(Vec<[u8; 59]>, String),
    V59(Vec<[u8; 60]>, String),
    V60(Vec<[u8; 61]>, String),
    V61(Vec<[u8; 62]>, String),
    V62(Vec<[u8; 63]>, String),
    V63(Vec<[u8; 64]>, String),
    V64(Vec<[u8; 65]>, String),
    V65(Vec<[u8; 66]>, String),
    V66(Vec<[u8; 67]>, String),
    V67(Vec<[u8; 68]>, String),
    V68(Vec<[u8; 69]>, String),
    V69(Vec<[u8; 70]>, String),
    V70(Vec<[u8; 71]>, String),
    V71(Vec<[u8; 72]>, String),
}

#[unsafe(no_mangle)]
pub fn retain_kept_variants(v: &mut Vec<(u64, u64, E)>) {
    v.retain(|a| matches!(a.2, E::V57(..) | E::V71(..)));
}

#[inline(never)]
pub fn drop_one(e: E) {
    drop(e);
}

#[inline(never)]
pub fn drop_vec(v: Vec<E>) {
    drop(v);
}
