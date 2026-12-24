//! RE-012 #3927 dec24 wave 18: constructors of the profiled mutex. See ../../README.md.
//! Values, the observer and the lock identity are layout stand-ins.
#![allow(dead_code)]
mod jem_shim;
use foundation::Shared;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, DefaultHasher};
use std::sync::Arc;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

unsafe extern "Rust" {
    fn value_drop(p: *mut u64);
}
pub mod profiled {
    use std::cell::UnsafeCell;
    use std::collections::HashMap;
    use std::hash::{BuildHasherDefault, DefaultHasher};
    use std::panic::Location;
    use std::sync::atomic::AtomicU8;
    pub struct Mutex<T: ?Sized> {
        raw: AtomicU8,
        data: UnsafeCell<T>,
    }
    impl<T> Mutex<T> {
        pub const fn new(v: T) -> Self {
            Mutex {
                raw: AtomicU8::new(0),
                data: UnsafeCell::new(v),
            }
        }
    }

    #[repr(C)]
    pub struct Observer {
        secondary: Option<f64>,
        body: [u64; 73],
        word: u32,
        alert: bool,
    }
    unsafe extern "Rust" {
        fn observer_create(mode: u32, threshold: f64, name: &str) -> Observer;
        fn observer_drop(o: &mut Observer);
        fn lock_id_new(name: String, at: &'static Location<'static>) -> LockId;
        fn lock_id_drop(o: &mut LockId);
    }
    impl Drop for Observer {
        #[inline(never)]
        fn drop(&mut self) {
            unsafe { observer_drop(self) }
        }
    }
    impl Observer {
        fn create(threshold: f64, name: &str) -> Self {
            unsafe { observer_create(0, threshold, name) }
        }
        fn with_secondary(mut self, s: f64) -> Self {
            self.secondary = Some(s);
            self
        }
        fn alerting_on(mut self) -> Self {
            self.alert = true;
            self
        }
    }
    #[repr(C)]
    pub struct LockId([u64; 4], bool);
    impl LockId {
        #[track_caller]
        fn new(name: String) -> Self {
            unsafe { lock_id_new(name, Location::caller()) }
        }
    }
    impl Drop for LockId {
        #[inline(always)]
        fn drop(&mut self) {
            unsafe { lock_id_drop(self) }
        }
    }

    type Compute = Box<dyn Fn(String) -> Observer + Send + Sync>;
    type Computes = HashMap<String, Observer, BuildHasherDefault<DefaultHasher>>;
    #[repr(C)]
    struct Profile {
        compute: Compute,
        acquire: Mutex<Observer>,
        computes: Mutex<Computes>,
        enabled: bool,
    }
    impl Profile {
        fn new(acquire: Observer, compute: Compute) -> Self {
            Self {
                compute,
                acquire: Mutex::new(acquire),
                computes: Mutex::new(Computes::default()),
                enabled: true,
            }
        }
    }
    pub struct ProfiledMutex<T> {
        state: Mutex<T>,
        lock: LockId,
        profile: Profile,
    }
    /// The constructor body. `$name` is evaluated once, in place.
    macro_rules! build {
        ($value:ident, $name:expr) => {{
            let name: String = $name;
            Self {
                state: Mutex::new($value),
                lock: LockId::new(name.clone()),
                profile: Profile::new(
                    Observer::create(1.0, &format!("profiled_mutex/{name}/acquire_all"))
                        .with_secondary(0.8)
                        .alerting_on(),
                    Box::new(move |action: String| {
                        let name = format!("profiled_mutex/{name}/compute/{action}");
                        Observer::create(1.0, &name).with_secondary(0.5).alerting_on()
                    }),
                ),
            }
        }};
    }
    #[track_caller]
    fn site_name() -> String {
        let site = Location::caller();
        foundation::site_name(foundation::Site {
            file: site.file(),
            line: site.line(),
        })
    }
    impl<T> ProfiledMutex<T> {
        /// Named by the caller.
        #[inline(never)]
        #[track_caller]
        pub fn new(value: T, name: &str) -> Self {
            build!(value, name.into())
        }
        /// Named after the construction site.
        #[inline(never)]
        #[track_caller]
        pub fn at(value: T) -> Self {
            Self::named(value, site_name())
        }
        #[track_caller]
        fn named(value: T, name: impl Into<String>) -> Self {
            build!(value, name.into())
        }
    }
}
use profiled::ProfiledMutex;
pub type V20 = HashMap<u64, [u64; 4], BuildHasherDefault<DefaultHasher>>;
pub struct V70([u64; 14]);
impl Drop for V70 {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { value_drop(&mut self.0[2]) }
    }
}

pub struct V88([u64; 17]);
impl Drop for V88 {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { value_drop(&mut self.0[3]) }
    }
}
mod a {
    use super::*;
    #[inline(never)]
    pub fn run(s: &str) {
        use std::hint::black_box as bb;
        bb(&ProfiledMutex::new(bb(Arc::new(Shared([0; 20]))), &s));
        bb(&ProfiledMutex::new(bb(V20::default()), &s));
        bb(&ProfiledMutex::new(bb(V70([0; 14])), &s));
        bb(&ProfiledMutex::at(bb(V88([0; 17]))));
    }
}
mod b {
    use super::*;
    #[inline(never)]
    pub fn run(s: &str) {
        use std::hint::black_box as bb;
        bb(&ProfiledMutex::new(bb(Arc::new(Shared([1; 20]))), &s));
        bb(&ProfiledMutex::new(bb(V20::default()), &s));
        bb(&ProfiledMutex::new(bb(V70([1; 14])), &s));
        bb(&ProfiledMutex::at(bb(V88([1; 17]))));
    }
}
fn main() {
    let s = std::env::args().next().unwrap();
    foundation::release(Arc::new(Shared([2; 20])));
    a::run(&s);
    b::run(&s[1..]);
}
