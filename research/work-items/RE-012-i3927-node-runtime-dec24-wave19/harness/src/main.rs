//! RE-012 #3927 dec24 wave 19: constructors of the profiled read/write lock. See ../../README.md.
//! Values, the observers, the limits and the lock identity are layout stand-ins.
#![allow(dead_code)]
mod jem_shim;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

unsafe extern "Rust" {
    fn value_drop(p: *mut u64);
}
pub mod profiled {
    use foundation::{LockId, Observers, Primary, Secondary, TIMING, observers};
    use std::cell::UnsafeCell;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    pub struct RwLock<T: ?Sized> {
        raw: AtomicU64,
        data: UnsafeCell<T>,
    }
    impl<T> RwLock<T> {
        pub const fn new(v: T) -> Self {
            Self {
                raw: AtomicU64::new(0),
                data: UnsafeCell::new(v),
            }
        }
    }
    #[derive(Clone, Copy)]
    pub struct Stamp {
        body: [u64; 31],
        at: Duration,
    }
    pub struct ProfiledRwLock<T> {
        lock: RwLock<T>,
        name: String,
        timing: bool,
        held: Option<u64>,
        id: LockId,
        read: Observers,
        write: Observers,
        last: Option<Stamp>,
    }
    /// A step that takes the finished lock by value. It is resolved per value type, so it is inlined only by LLVM.
    pub trait Step: Sized {
        fn step(lock: ProfiledRwLock<Self>) -> ProfiledRwLock<Self>;
    }
    impl<const A: usize, const B: usize> Step for super::V<A, B> {
        #[inline]
        fn step(lock: ProfiledRwLock<Self>) -> ProfiledRwLock<Self> {
            lock
        }
    }
    /// The constructor body, shared by both forms.
    macro_rules! build {
        ($value:ident, $name:ident, $primary:ident, $secondary:ident) => {
            Self {
                lock: RwLock::new($value),
                name: $name.to_string(),
                timing: TIMING.load(Ordering::Relaxed),
                held: None,
                id: LockId::new($name.to_string()),
                read: observers($name, true, $primary.clone(), $secondary.clone()),
                write: observers($name, false, $primary, $secondary),
                last: None,
            }
        };
    }
    impl<T: Step> ProfiledRwLock<T> {
        /// The caller chooses the limits.
        #[inline(never)]
        #[track_caller]
        pub fn with_limits(value: T, name: &str, primary: Option<Primary>, secondary: Option<Secondary>) -> Self {
            build!(value, name, primary, secondary)
        }
        /// No limits.
        #[inline(never)]
        #[track_caller]
        pub fn new(value: T, name: &str) -> Self {
            T::step(Self::unlimited(value, name))
        }
        #[track_caller]
        fn unlimited(value: T, name: &str) -> Self {
            let primary: Option<Primary> = None;
            let secondary: Option<Secondary> = None;
            build!(value, name, primary, secondary)
        }
    }
}
use profiled::ProfiledRwLock;

/// A value of `8 * (A + B)` bytes with two fields to drop.
pub struct V<const A: usize, const B: usize>(Half<A>, Half<B>);
pub struct Half<const N: usize>([u64; N]);
impl<const N: usize> Drop for Half<N> {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { value_drop(&mut self.0[0]) }
    }
}
fn v<const A: usize, const B: usize>(k: u64) -> V<A, B> {
    std::hint::black_box(V(Half([k; A]), Half([k; B])))
}
macro_rules! callers {
    ($m:ident, $k:literal) => {
        mod $m {
            use super::*;
            use std::hint::black_box as bb;
            #[inline(never)]
            pub fn run(s: &str) {
                bb(&ProfiledRwLock::new(v::<1, 2>($k), s));
                bb(&ProfiledRwLock::new(v::<2, 3>($k), s));
                bb(&ProfiledRwLock::new(v::<3, 4>($k), s));
                bb(&ProfiledRwLock::new(v::<4, 4>($k), s));
                bb(&ProfiledRwLock::new(v::<6, 7>($k), s));
                bb(&ProfiledRwLock::new(v::<8, 8>($k), s));
                bb(&ProfiledRwLock::with_limits(v::<4, 4>($k), s, bb(None), bb(None)));
                bb(&ProfiledRwLock::with_limits(
                    v::<71, 71>($k),
                    s,
                    bb(None),
                    bb(None),
                ));
            }
        }
    };
}
callers!(a, 0);
callers!(b, 1);
fn main() {
    let s = std::env::args().next().unwrap();
    a::run(&s);
    b::run(&s[1..]);
}
