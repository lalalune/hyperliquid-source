use node115_base::lock_id::{CodeLocation, name::LockIdRef};
use parking_lot::RwLock;
use rustc_hash::FxHashMap;
use std::{
    hint::black_box,
    sync::{LazyLock, atomic::AtomicU64},
};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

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

fn main() {
    black_box(register_name as *const ());
    black_box(std::ptr::drop_in_place::<Registered> as *const ());
}

#[test]
fn teardown_clears_incident_edges_even_when_disabled_or_name_is_absent() {
    use std::mem::{offset_of, size_of};
    assert_eq!(offset_of!(Registered, enabled), 32);
    assert_eq!(size_of::<Registered>(), 40);
    let a = register_name(String::from("A"));
    let mut b = register_name(String::from("B"));
    let c = register_name(String::from("C"));
    let (x, y, z) = (a.key, b.key, c.key);
    let witness = (x.location, z.location);
    assert!(!a.enabled);
    b.enabled = true;
    for pair in [(x, x), (y, x), (x, z), (z, y), (y, z), (z, z)] {
        EDGES.write().insert(pair, witness);
    }
    drop(a);
    assert!(!NAMES.read().contains_key(&x));
    assert_eq!(NAMES.write().remove(&y).as_deref(), Some("B"));
    assert_eq!(EDGES.read().len(), 3);
    drop(b);
    assert_eq!(EDGES.read().len(), 1);
    assert_eq!(EDGES.read()[&(z, z)], witness);
    assert_eq!(z.name_in(&NAMES.read()), "C");
    drop(c);
    assert!(NAMES.read().is_empty());
    assert!(EDGES.read().is_empty());
}
