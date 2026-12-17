#![forbid(unsafe_code)]
use parking_lot::{Mutex, MutexGuard};
use std::collections::BTreeSet;
use std::hint::black_box;
include!("../../../src/node115-base/src/registration/token.rs");

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
static NAMES: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
#[inline(always)]
fn names() -> MutexGuard<'static, BTreeSet<String>> {
    NAMES.lock()
}

fn main() {
    // Retain guard cleanup for both a supplied lock and the global set.
    fn require_name(lock: &Mutex<BTreeSet<String>>, name: &str) {
        assert!(lock.lock().contains(name));
    }
    black_box(require_name as *const ());
    black_box(Registration::strict as *const ());
    black_box(Registration::with_fallback::<fn() -> u64> as *const ());
    black_box(std::ptr::drop_in_place::<Registration> as *const ());
    black_box(BTreeSet::<String>::insert as *const ());
    black_box(BTreeSet::<String>::remove::<String> as *const ());
}
