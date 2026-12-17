//! IP pool initialization projection. Compiled with the registry-release
//! types and compute-factory observer boundary by the accompanying replay.
use node115_base::lock_id::LockId;
use std::{
    collections::HashMap,
    hash::{BuildHasherDefault, DefaultHasher},
};
type Metrics = HashMap<String, Observer, BuildHasherDefault<DefaultHasher>>;
#[repr(C)]
pub struct Pool {
    global: S,
    inner: Profiled,
}
#[repr(C)]
struct Profiled {
    state: Guarded,
    lock: LockId,
    timing: Timing,
}
#[repr(C)]
struct Timing {
    compute: Box<dyn Fn(String) -> Observer>,
    all: Mutex<Observer>,
    metrics: Mutex<Metrics>,
    sampling: bool,
}
#[cfg(not(test))]
unsafe extern "Rust" {
    fn release_observer(o: &mut Observer);
}
impl Drop for Observer {
    #[inline(never)]
    fn drop(&mut self) {
        #[cfg(not(test))]
        unsafe {
            release_observer(self)
        }
    }
}
impl Profiled {
    #[track_caller]
    fn new(registry: Registry, name: impl Into<String>) -> Self {
        let name: String = name.into();
        let state = Guarded {
            raw: parking_lot::lock_api::RawMutex::INIT,
            registry: std::mem::ManuallyDrop::new(registry),
        };
        let lock = LockId::new(name.clone());

        let path = format!("profiled_mutex/{name}/acquire_all");
        let o = unsafe { observe(0, &path, 1.) }.scaled(0.8);
        let timing = Timing {
            compute: factory(name),
            all: Mutex::new(o),
            metrics: Mutex::new(Metrics::default()),
            sampling: true,
        };
        Self {
            state,
            lock,
            timing,
        }
    }
}
#[unsafe(no_mangle)]
pub fn construct(global: usize, limit: usize, pool: &str) -> Pool {
    Pool {
        global: Arc::new(Semaphore::new(global)),
        inner: Profiled::new(
            Registry {
                map: Map::Small(Ring {
                    storage: Vec::new(),
                    count: 0,
                }),
                limit,
                interval: 60.,
                last: None,
            },
            format!("{pool}_ip_semaphore"),
        ),
    }
}

impl Observer {
    fn scaled(mut self, secondary: f64) -> Self {
        self.secondary = Some(secondary);
        self.scaled = true;
        self
    }
}

// Keep the complete mutex as the argument of the unwind cleanup.
#[repr(C)]
struct Guarded {
    raw: parking_lot::RawMutex,
    registry: std::mem::ManuallyDrop<Registry>,
}
impl Drop for Guarded {
    #[inline(never)]
    fn drop(&mut self) {
        // Sole owner. No other path extracts or destroys the contents.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.registry) }
    }
}

const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Pool>() == 800);
    assert!(offset_of!(Pool, inner) == 8);
    assert!(offset_of!(Profiled, lock) == 72);
    assert!(offset_of!(Profiled, timing) == 112);
    assert!(offset_of!(Timing, all) == 16);
    assert!(offset_of!(Timing, metrics) == 632);
    assert!(offset_of!(Timing, sampling) == 672);
};

#[cfg(test)]
#[test]
fn callers() {
    // Extracted by replay.py from the instructions preceding the shared call slot.
    for (pool, global, limit) in include!("callers.rs") {
        let p = construct(global, limit, pool);
        assert_eq!(p.global.available_permits(), global);
        let g = p
            .global
            .clone()
            .try_acquire_many_owned(global as u32)
            .unwrap();
        assert!(p.global.try_acquire().is_err());
        drop(g);
        assert_eq!(p.global.available_permits(), global);
        let inner = &p.inner;
        let registry = &*inner.state.registry;
        assert!(matches!(&registry.map,Map::Small(r) if r.count==0 && r.storage.capacity()==0));
        assert_eq!(registry.interval, 60.);
        assert!(registry.last.is_none());
        assert_eq!(registry.limit, limit);
        assert!(!inner.lock.deadlock_detection);
        assert!(format!("{:?}", inner.lock).contains(&format!("{pool}_ip_semaphore")));
        let t = &inner.timing;
        assert!(t.sampling && t.metrics.lock().capacity() == 0);
        let all = t.all.try_lock().unwrap();
        assert_eq!(all.secondary, Some(0.8));
        assert!(all.scaled);
        let entry = (t.compute)("key".into());
        assert_eq!(entry.secondary, Some(0.5));
        assert!(entry.scaled);
        assert_eq!(
            CALLS.take(),
            [
                format!("profiled_mutex/{pool}_ip_semaphore/acquire_all"),
                format!("profiled_mutex/{pool}_ip_semaphore/compute/key")
            ]
        );
    }
}
#[cfg(test)]
#[test]
fn capacity_boundary() {
    let max = usize::MAX >> 3;
    for n in [0, max] {
        let p = construct(n, 0, "test");
        assert_eq!(p.global.available_permits(), n);
        assert_eq!(CALLS.take().len(), 1);
    }
    for n in [max + 1, usize::MAX] {
        assert!(std::panic::catch_unwind(|| construct(n, 1, "bad")).is_err());
        assert!(CALLS.take().is_empty());
    }
}
