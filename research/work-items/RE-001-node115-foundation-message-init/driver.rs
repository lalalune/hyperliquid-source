#![allow(dead_code)]
use node115_base::{cadence::FlushGate, lock_id::CodeLocation, time::NaiveDateTime};
use rustc_hash::FxHashMap;
#[cfg(not(test))]
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
struct Cache<T> {
    path: String,
    values: Vec<(T, [u64; 2])>,
    gate: FlushGate,
    error: Option<anyhow::Error>,
    stamp: NaiveDateTime,
}
#[repr(C)]
struct State {
    label: String,
    empty: String,
    first: Cache<Vec<String>>,
    second: Cache<String>,
    one: Option<String>,
    two: Option<String>,
    a: FxHashMap<u64, u64>,
    b: FxHashMap<(CodeLocation, bool), (FlushGate, FlushGate, u64)>,
    c: FxHashMap<String, u64>,
    d: [u64; 2],
    e: bool,
    f: bool,
}
#[track_caller]
#[inline(never)]
#[cfg(not(test))]
fn load<T>() -> Cache<T> {
    black_box(std::panic::Location::caller());
    black_box(std::any::type_name::<T>());
    assert!(black_box(true));
    black_box(None).unwrap()
}
#[inline(never)]
fn init() -> State {
    let first = load();
    let second = load();
    State {
        label: "N/A (non-production)".to_string(),
        empty: String::new(),
        first,
        second,
        one: None,
        two: None,
        a: Default::default(),
        b: Default::default(),
        c: Default::default(),
        d: [0; 2],
        e: false,
        f: false,
    }
}
#[cfg(not(test))]
fn main() {
    black_box(log_init as *const ());
    black_box(init as *const ());
    black_box(load::<String> as *const ());
    black_box(load::<Vec<String>> as *const ());
}

#[repr(C)]
struct Group<const N: usize> {
    labels: [Option<String>; 3],
    tail: [u64; N],
}
#[repr(C)]
struct LogState {
    first: Option<Group<1>>,
    extra: Option<Box<u64>>,
    flag: bool,
    second: Option<Group<8>>,
}
#[inline(never)]
fn log_init() -> LogState {
    LogState {
        first: None,
        extra: None,
        flag: false,
        second: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    pub static DROPS: AtomicUsize = AtomicUsize::new(0);
    #[derive(Debug)]
    pub struct Marker;
    impl std::fmt::Display for Marker {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("marker")
        }
    }
    impl std::error::Error for Marker {}
    impl Drop for Marker {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    #[test]
    fn second_loader_panic_releases_the_first_error_once() {
        assert!(std::panic::catch_unwind(init).is_err());
        assert_eq!(DROPS.load(Ordering::Relaxed), 1);
    }
    #[test]
    fn empty_log_and_cache_layouts() {
        assert_eq!(std::mem::size_of::<State>(), 408);
        assert_eq!(std::mem::size_of::<Cache<String>>(), 96);
        assert_eq!(std::mem::size_of::<Cache<Vec<String>>>(), 96);
        assert_eq!(std::mem::offset_of!(Cache<String>, error), 72);
        assert_eq!(std::mem::size_of::<Option<LogState>>(), 232);
        assert_eq!(std::mem::offset_of!(LogState, second), 96);
        let log = log_init();
        assert!(log.first.is_none() && log.extra.is_none() && !log.flag && log.second.is_none());
    }
}

#[cfg(test)]
fn load<T: 'static>() -> Cache<T> {
    if std::any::TypeId::of::<T>() == std::any::TypeId::of::<String>() {
        panic!("second loader")
    }
    Cache {
        path: String::from("first"),
        values: Vec::new(),
        gate: FlushGate::configured(),
        error: Some(tests::Marker.into()),
        stamp: node115_base::time::from_unix_millis(0).unwrap(),
    }
}
