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

#[inline(never)]
pub fn retry(group: &'static str, name: &str) -> Registration {
    Registration::with_fallback(group, name, external::fresh_suffix)
}

#[cfg(not(split))]
mod clock;
#[cfg(not(split))]
#[path = "suffix.rs"]
mod external;
#[cfg(not(split))]
#[path = "generator.rs"]
mod generator;
fn main() {
    // Retain guard cleanup for both a supplied lock and the global set.
    fn require_name(lock: &Mutex<BTreeSet<String>>, name: &str) {
        assert!(lock.lock().contains(name));
    }
    black_box(require_name as *const ());
    black_box(Registration::strict as *const ());
    black_box(retry as *const ());
    black_box(std::ptr::drop_in_place::<Registration> as *const ());
    black_box(BTreeSet::<String>::insert as *const ());
    black_box(BTreeSet::<String>::remove::<String> as *const ());
}

#[test]
fn occupied_retry_keeps_both_registrations() {
    use std::panic::catch_unwind;
    let group = "retry";
    let first = Registration::with_fallback(group, "x", || panic!("unexpected suffix"));
    let second = Registration::strict(group, "x_7");
    let err = catch_unwind(|| Registration::with_fallback(group, "x", || 7)).unwrap_err();
    assert_eq!(
        err.downcast_ref::<String>().unwrap(),
        "SingletonSet could not register retry::x_7"
    );
    for name in ["x", "x_7"] {
        assert!(catch_unwind(|| Registration::strict(group, name)).is_err());
    }
    drop(second);
    let retry = Registration::with_fallback(group, "x", || 7);
    assert!(retry.renamed());
    assert_eq!(retry.name(), "x_7");
    drop(first);
    drop(Registration::strict(group, "x"));
    drop(retry);
    drop(Registration::strict(group, "x_7"));
}
