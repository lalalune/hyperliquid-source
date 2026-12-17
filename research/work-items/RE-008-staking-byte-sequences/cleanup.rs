#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet, VecDeque};
type Validator = [u8; 20];
pub struct Stake {
    effective: u64,
    target: u64,
}
pub enum Store<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub struct CValidatorStakes {
    max_n_validators: Option<usize>,
    validator_to_stake: Store<Validator, Stake>,
    hv: BTreeSet<Validator>,
}
#[no_mangle]
pub static CLEANUP: unsafe fn(*mut CValidatorStakes) = std::ptr::drop_in_place;
#[no_mangle]
pub static MAP: unsafe fn(*mut BTreeMap<Validator, Stake>) = std::ptr::drop_in_place;
// Allocator model from RE-008-node115-lifecycle-vec-from-btree-iter/candidate.rs (MIT).
mod jem {
    //! Stand-in for a tikv-jemallocator style global allocator: malloc for small aligned layouts,
    //! mallocx otherwise, sdallocx on free. Its calls become GOT calls in the compiled body.
    use std::alloc::{GlobalAlloc, Layout};
    pub struct Jemalloc;
    #[global_allocator]
    static ALLOC: Jemalloc = Jemalloc;
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    fn flags(layout: Layout) -> i32 {
        if layout.align() <= 16 && layout.align() <= layout.size() {
            0
        } else {
            layout.align().trailing_zeros() as i32
        }
    }
    unsafe impl GlobalAlloc for Jemalloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            let f = flags(l);
            if f == 0 {
                unsafe { _rjem_malloc(l.size()) }
            } else {
                unsafe { _rjem_mallocx(l.size(), f) }
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { _rjem_sdallocx(p, l.size(), flags(l)) }
        }
    }
}

// A second user of the set iterator changes which drop loops LLVM inlines.
#[cfg(not(isolated))]
#[no_mangle]
pub fn pop_set(it: &mut std::collections::btree_set::IntoIter<Validator>) -> Option<Validator> {
    it.next()
}
