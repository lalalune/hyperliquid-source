#![allow(dead_code)]
#[path = "../../../src/node115-base/src/lock_id.rs"]
mod lock_id;
use lock_id::*;
use std::hint::black_box;
#[path = "../../../src/node115-base/src/lazy_mutex.rs"]
mod lazy_mutex;
#[path = "../../../src/node115-base/src/limited_display.rs"]
mod limited_display;
#[path = "../../../src/node115-base/src/occurrences.rs"]
mod occurrences;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub fn retain() {
    black_box(lazy_mutex::LazyLockId::id as *const ());
    black_box(LockId::is_held as *const ());
    black_box(LockId::held_locks as *const ());
    black_box(LockId::new as *const ());
    black_box(LockId::with_tracking::<()> as fn(&LockId, fn(bool, &[LockOrderingViolation])));
    black_box(std::ptr::drop_in_place::<LockId> as *const ());
    black_box(<LockId as std::fmt::Debug>::fmt as *const ());
    black_box(<LockLocation as std::fmt::Debug>::fmt as *const ());
    black_box(<LockOrderingViolation as std::fmt::Debug>::fmt as *const ());
}
