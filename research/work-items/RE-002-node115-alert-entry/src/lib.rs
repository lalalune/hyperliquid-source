#![forbid(unsafe_code)]
#![allow(dead_code)]

#[path = "../../../../src/node115-base/src/limited_display.rs"]
mod limited_display;
#[path = "../../../../src/node115-base/src/lock_id.rs"]
mod lock_id;

mod occurrences {
    use super::lock_id::CodeLocation;
    use parking_lot::{Mutex, MutexGuard};
    use rustc_hash::FxHashMap;
    use std::sync::LazyLock;
    use std::time::Instant;

    type Table = FxHashMap<CodeLocation, (Instant, u64)>;
    static COUNTERS: LazyLock<Mutex<Table>> = LazyLock::new(|| Mutex::new(Table::default()));
    fn counters() -> MutexGuard<'static, Table> {
        COUNTERS.lock()
    }

    include!("../../../../src/node115-base/src/occurrences/count.rs");

    pub fn retain() {
        use std::hint::black_box;
        black_box(Table::try_reserve as *const ());
        black_box(occurrence as *const ());
        black_box(Table::entry as *const ());
        black_box(
            std::ops::Deref::deref as fn(&'static LazyLock<Mutex<Table>>) -> &'static Mutex<Table>,
        );
    }
}

mod alerts {
    use super::lock_id::CodeLocation;
    use parking_lot::Mutex;
    use rustc_hash::FxHashMap;
    use std::sync::LazyLock;
    use std::time::Instant;

    pub struct Seen {
        pub first: Instant,
        pub last: Instant,
        pub swallowed: u64,
        pub total: u64,
        pub flag: u32,
    }
    static SEEN: LazyLock<Mutex<FxHashMap<CodeLocation, Seen>>> = LazyLock::new(|| Mutex::new(FxHashMap::default()));

    #[inline(never)]
    pub fn note(loc: CodeLocation, now: Instant) -> u64 {
        let mut g = SEEN.lock();
        let e = g.entry(loc).or_insert(Seen { first: now, last: now, swallowed: 0, total: 0, flag: 0 });
        e.total += 1;
        e.last = now;
        e.swallowed
    }
}

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub fn retain() {
    use limited_display::LimitedDisplay;
    use lock_id::LockLocation;
    use lock_id::{LockId, LockOrderingViolation};
    use std::fmt::Debug;
    use std::hint::black_box;
    occurrences::retain();
    black_box(alerts::note as *const ());
    black_box(<LimitedDisplay<&&LockId> as Debug>::fmt as *const ());
    black_box(<LimitedDisplay<&Option<LockLocation>> as Debug>::fmt as *const ());
    black_box(<LimitedDisplay<&Vec<LockLocation>> as Debug>::fmt as *const ());
    black_box(<LimitedDisplay<&Vec<LockOrderingViolation>> as Debug>::fmt as *const ());
    black_box(<&Vec<LockLocation> as Debug>::fmt as *const ());
    black_box(<&Vec<LockOrderingViolation> as Debug>::fmt as *const ());
    black_box(LockId::with_tracking::<()> as fn(&LockId, fn(bool, &[LockOrderingViolation])));
}
