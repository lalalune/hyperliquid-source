//! Adapted from RE-001-node115-lock-registry/harness.rs (MIT).
use node115_base::lock_id::{CodeLocation, name::LockIdRef};
use parking_lot::RwLock;
use rustc_hash::FxHashMap;
use std::sync::{LazyLock, atomic::AtomicU64};

static NEXT: AtomicU64 = AtomicU64::new(0);
static NAMES: LazyLock<RwLock<FxHashMap<LockIdRef, String>>> = LazyLock::new(Default::default);
static EDGES: LazyLock<RwLock<FxHashMap<(LockIdRef, LockIdRef), (CodeLocation, CodeLocation)>>> =
    LazyLock::new(Default::default);

#[repr(C)]
pub struct Registered {
    key: LockIdRef,
    enabled: bool,
}

#[unsafe(no_mangle)]
#[track_caller]
pub fn register_name(name: String) -> Registered {
    let id = Registered {
        key: LockIdRef::next(&NEXT),
        enabled: false,
    };
    NAMES.write().insert(id.key, name);
    id
}

impl Drop for Registered {
    #[inline(never)]
    fn drop(&mut self) {
        NAMES.write().remove(&self.key);
        self.key.remove_incident_edges(&mut EDGES.write());
    }
}
