//! RE-010 probe (MIT): alloc DedupSortedIter::next for BTreeMap::from_iter over (K, V) rows, the instance node 115
//! 0x4d574e0 runs for bulk_push 0x4cb6b80 (VoteGlobalAction keys). K and V are stand-ins with the node's sizes
//! (240 and 64 bytes), K's 134-variant u64 tag niche (0x86 / 0x87 for the peeked Option<Option<(K, V)>>), an
//! out-of-line PartialEq that may unwind, and out-of-line drops that may unwind (K holds maps, as VoteGlobalAction
//! holds L1Maps). The allocator forwards like tikv-jemallocator; the jemalloc symbols stay unresolved; nothing runs.
use std::collections::BTreeMap;
#[repr(u64)]
pub enum K {
    V0(String, [u64; 26]),
    V1(Vec<u64>, String, String),
    V2(String),
    W0(BTreeMap<u64, String>, BTreeMap<u64, Vec<String>>),
    W1(Vec<String>, BTreeMap<String, u64>),
    W2(Box<K>),
    V6,
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V13,
    V14,
    V15,
    V16,
    V17,
    V18,
    V19,
    V20,
    V21,
    V22,
    V23,
    V24,
    V25,
    V26,
    V27,
    V28,
    V29,
    V30,
    V31,
    V32,
    V33,
    V34,
    V35,
    V36,
    V37,
    V38,
    V39,
    V40,
    V41,
    V42,
    V43,
    V44,
    V45,
    V46,
    V47,
    V48,
    V49,
    V50,
    V51,
    V52,
    V53,
    V54,
    V55,
    V56,
    V57,
    V58,
    V59,
    V60,
    V61,
    V62,
    V63,
    V64,
    V65,
    V66,
    V67,
    V68,
    V69,
    V70,
    V71,
    V72,
    V73,
    V74,
    V75,
    V76,
    V77,
    V78,
    V79,
    V80,
    V81,
    V82,
    V83,
    V84,
    V85,
    V86,
    V87,
    V88,
    V89,
    V90,
    V91,
    V92,
    V93,
    V94,
    V95,
    V96,
    V97,
    V98,
    V99,
    V100,
    V101,
    V102,
    V103,
    V104,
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
    V126,
    V127,
    V128,
    V129,
    V130,
    V131,
    V132,
    V133,
}
impl PartialEq for K {
    #[inline(never)]
    fn eq(&self, o: &Self) -> bool {
        match (self, o) {
            (K::V0(a, x), K::V0(b, y)) => a == b && x == y,
            (K::V1(a, c, e), K::V1(b, d, f)) => a == b && c == d && e == f,
            (K::V2(a), K::V2(b)) => {
                if a.len() == usize::MAX { panic!() }
                a == b
            }
            _ => std::mem::discriminant(self) == std::mem::discriminant(o),
        }
    }
}
impl Eq for K {}
impl PartialOrd for K {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(o)) }
}
impl Ord for K {
    #[inline(never)]
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        let d = |k: &K| match k { K::V0(..) => 0u8, K::V1(..) => 1, _ => 2 };
        d(self).cmp(&d(o))
    }
}
pub enum V {
    A(String, String, u64, u64),
    B(Vec<u64>, String),
    C(BTreeMap<u64, String>),
    D(u64),
}
#[inline(never)]
pub fn build(rows: Vec<(K, V)>) -> BTreeMap<K, V> {
    rows.into_iter().collect()
}
#[unsafe(no_mangle)]
pub static BUILD: fn(Vec<(K, V)>) -> BTreeMap<K, V> = build;
use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
#[inline]
fn layout_to_flags(align: usize, size: usize) -> i32 {
    if align <= 16 && align <= size { 0 } else { align.trailing_zeros() as i32 }
}
pub struct Je;
unsafe impl GlobalAlloc for Je {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = layout_to_flags(l.align(), l.size());
        unsafe { if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) } }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), layout_to_flags(l.align(), l.size())) }
    }
}
#[global_allocator]
static A: Je = Je;

