use node115_base::lock_id::{
    CodeLocation,
    diagnostic::{LockId, LockLocation},
};
#[path = "../../../src/node115-base/src/lock_id/name.rs"]
mod name;
use name::LockIdRef;
use parking_lot::RwLock;
use rustc_hash::FxHashMap;
use std::{fmt, hint::black_box, sync::LazyLock};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

static NAMES: LazyLock<RwLock<FxHashMap<LockIdRef, String>>> = LazyLock::new(Default::default);

impl fmt::Debug for LockIdRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.fmt_with_name(f, |key| key.name_in(&NAMES.read()))
    }
}

fn main() {
    black_box(<&&LockId<LockIdRef> as fmt::Debug>::fmt as *const ());
    black_box(<&LockLocation<LockIdRef> as fmt::Debug>::fmt as *const ());
}
