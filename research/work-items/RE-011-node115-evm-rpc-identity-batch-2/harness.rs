use std::hint::black_box;
#[global_allocator]
static ALLOC: std::alloc::System = std::alloc::System;
use support::Semaphore;
#[allow(dead_code)]
mod limiter;
mod permit_pools;
use permit_pools::{ConfigTracker, PermitPool, PermitPools, PoolConfig as Config};
type Limiter = PermitPools<Tracker, Semaphore>;
impl PermitPool for Semaphore {
    #[inline(always)]
    fn new(n: usize) -> Self {
        Semaphore::new(n)
    }
}
#[repr(C)]
struct Tracker {
    path: String,
    config: [Config; 2],
    check: [u64; 3],
    error: Option<Box<Error>>,
    stamp: [u64; 2],
}
impl ConfigTracker for Tracker {
    fn root() -> &'static String {
        &support::PATHS.root
    }
    #[track_caller]
    #[inline(never)]
    fn open(path: (String, bool)) -> Tracker {
        black_box(core::panic::Location::caller());
        if black_box(false) {
            panic!()
        }
        black_box(Tracker {
            path: path.0,
            config: [Config {
                count: 0,
                timeout: 0.,
            }; 2],
            check: [0; 3],
            error: None,
            stamp: [0; 2],
        })
    }
    #[track_caller]
    #[inline(never)]
    fn reload(&mut self) -> bool {
        black_box((self, core::panic::Location::caller()));
        black_box(false)
    }
    #[inline(always)]
    fn config(&self) -> &[Config; 2] {
        if let Some(e) = &self.error {
            support::report(
                Default::default(),
                format_args!(
                    "{}",
                    Message(format_args!("Last load of FileModTimeTracker failed: {e}"))
                ),
            );
        }
        &self.config
    }
}
fn main() {
    black_box(init as fn() -> _);
    black_box(Tracker::open as fn((String, bool)) -> _);
    black_box(wrap as fn(Limiter) -> _);
    black_box(Tracker::reload as fn(&mut Tracker) -> bool);
    black_box(Limiter::select as fn(&mut Limiter, limiter::LimiterSelector) -> _);
}
struct Message<'a>(std::fmt::Arguments<'a>);
impl std::fmt::Display for Message<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
#[inline(never)]
#[track_caller]
fn wrap(l: Limiter) -> std::sync::Mutex<Limiter> {
    black_box(core::panic::Location::caller());
    if black_box(false) {
        panic!()
    }
    black_box(std::sync::Mutex::new(l))
}
struct Error(String);
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
impl Drop for Error {
    fn drop(&mut self) {
        if black_box(false) {
            panic!()
        }
    }
}
#[inline(never)]
fn init() -> std::sync::Mutex<Limiter> {
    Limiter::construct(|p| wrap(p))
}
