#![forbid(unsafe_code)]
#![allow(dead_code)]

#[path = "../../../src/node115-base/src/limited_display.rs"]
mod limited_display;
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

    include!("../../../src/node115-base/src/occurrences/count.rs");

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

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub fn retain() {
    use limited_display::LimitedDisplay;
    use lock_id::LockLocation;
    use lock_id::{LockId, LockOrderingViolation};
    use std::fmt::Debug;
    use std::hint::black_box;
    occurrences::retain();
    type Id = lock_id::LockIdentity;
    black_box(
        <rustc_hash::FxBuildHasher as std::hash::BuildHasher>::hash_one::<&(Id, Id)> as *const (),
    );
    black_box(rustc_hash::FxHashMap::<Id, String>::try_reserve as *const ());
    black_box(
        rustc_hash::FxHashMap::<(Id, Id), lock_id::LockOrderWitness>::try_reserve as *const (),
    );
    black_box(LockId::new as *const ());
    black_box(lock_id::observe as *const ());
    black_box(std::mem::drop::<LockId> as *const ());
    black_box(<lock_id::LockIdentity as Debug>::fmt as *const ());
    black_box(<LimitedDisplay<&&LockId> as Debug>::fmt as *const ());
    black_box(<LimitedDisplay<&Option<LockLocation>> as Debug>::fmt as *const ());
    black_box(<LimitedDisplay<&Vec<LockLocation>> as Debug>::fmt as *const ());
    black_box(<LimitedDisplay<&Vec<LockOrderingViolation>> as Debug>::fmt as *const ());
    black_box(<&Vec<LockLocation> as Debug>::fmt as *const ());
    black_box(<&Vec<LockOrderingViolation> as Debug>::fmt as *const ());
    black_box(LockId::with_tracking::<()> as fn(&LockId, fn(bool, &[LockOrderingViolation])));
}
