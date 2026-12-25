//! Probe (MIT) for node 115 0x26707f0 / 0x364fda0: alloc DedupSortedIter::next of BTreeMap::from_iter over
//! (VoteGlobalAction, (L1Map<Address, u64>, L1Map<Address, ()>)) rows, with the real derived VoteGlobalAction::eq
//! (RE-001-node115-alt-vote-ordering) inlined into it. The ValidatorL1VoteAction rows (node 0x2672ee0) and one
//! BTreeMap::insert user are context that the node unit also holds. The allocator forwards like
//! tikv-jemallocator; the jemalloc symbols stay unresolved; nothing runs.
use std::collections::BTreeMap;
pub use vote_ordering::VoteGlobalAction as K;
pub use vote_ordering::l1_map::L1Map;
pub use vote_ordering::action::Address;
pub type V = (L1Map<Address, u64>, L1Map<Address, ()>);
#[inline(never)]
pub fn build(rows: Vec<(K, V)>) -> BTreeMap<K, V> {
    rows.into_iter().collect()
}
#[unsafe(no_mangle)]
pub static BUILD: fn(Vec<(K, V)>) -> BTreeMap<K, V> = build;
pub use vote_ordering::action::ValidatorL1VoteAction;
#[repr(C)]
pub struct Vote(String, L1Map<String, (u64, u64)>, [u64; 2], L1Map<u64, [u64; 3]>, [u64; 3]);
#[inline(never)]
pub fn build2(rows: Vec<(ValidatorL1VoteAction, Vote)>) -> BTreeMap<ValidatorL1VoteAction, Vote> {
    rows.into_iter().collect()
}
#[unsafe(no_mangle)]
pub static BUILD2: fn(Vec<(ValidatorL1VoteAction, Vote)>) -> BTreeMap<ValidatorL1VoteAction, Vote> = build2;
#[inline(never)]
pub fn ins(m: &mut BTreeMap<K, V>, k: K, v: V) -> Option<V> { m.insert(k, v) }
#[unsafe(no_mangle)]
pub static INS: fn(&mut BTreeMap<K, V>, K, V) -> Option<V> = ins;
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
