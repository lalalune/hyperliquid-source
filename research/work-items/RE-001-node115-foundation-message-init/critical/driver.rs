#![allow(dead_code)]
use node115_base::{cadence::FlushGate, lock_id::CodeLocation, time::NaiveDateTime};
use rustc_hash::FxHashMap;
#[cfg(not(test))]
use std::hint::black_box;
use std::mem::{offset_of, size_of};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Same ownership as the two independently checked cleanup bodies in ../driver.rs.
#[repr(C)]
struct Cache<T> {
    path: String,
    values: Vec<(T, [u64; 2])>,
    gate: FlushGate,
    error: Option<anyhow::Error>,
    stamp: NaiveDateTime,
}

// Layout witnesses for otherwise unnamed fields. The initializer does not
// establish the key types of the empty tables or the meaning of either flag.
struct State {
    flag_a: bool,
    flag_b: bool,
    label: String,
    ignore: Option<Cache<Vec<String>>>,
    ack: Option<Cache<String>>,
    first: Option<String>,
    second: Option<String>,
    counts: (u64, u64),
    by_number: FxHashMap<u64, u64>,
    empty: String,
    by_location: FxHashMap<(CodeLocation, bool), (FlushGate, FlushGate, u64)>,
    by_text: FxHashMap<String, u64>,
}

const _: () = {
    assert!(size_of::<State>() == 408);
    assert!(size_of::<Cache<Vec<String>>>() == 96 && size_of::<Cache<String>>() == 96);
    assert!(offset_of!(State, label) == 0 && offset_of!(State, empty) == 24);
    assert!(offset_of!(State, ignore) == 48 && offset_of!(State, ack) == 144);
    assert!(offset_of!(State, first) == 240 && offset_of!(State, second) == 264);
    assert!(offset_of!(State, by_number) == 288 && offset_of!(State, by_location) == 320);
    assert!(offset_of!(State, by_text) == 352 && offset_of!(State, counts) == 384);
    assert!(offset_of!(State, flag_a) == 400 && offset_of!(State, flag_b) == 401);
};

// Compile-only boundary for the two file trackers. Encode T so that the
// verifier can identify the two instantiations independently of their order.
#[track_caller]
#[inline(never)]
#[cfg(not(test))]
fn load<T>() -> Cache<T> {
    black_box(std::panic::Location::caller());
    black_box(std::any::type_name::<T>());
    assert!(black_box(true));
    black_box(None).unwrap()
}

impl State {
    #[inline(always)]
    fn assemble(ignore: Cache<Vec<String>>, ack: Cache<String>) -> Self {
        let label = "N/A (non-production)".to_owned();
        Self {
            ignore: Some(ignore),
            ack: Some(ack),
            flag_a: false,
            flag_b: false,
            label,
            first: None,
            second: None,
            counts: (0, 0),
            by_number: Default::default(),
            empty: String::new(),
            by_location: Default::default(),
            by_text: Default::default(),
        }
    }

    // Transferring the two temporaries to the builder gives the first
    // tracker a separate cleanup path if evaluation of the second fails.
    #[inline(never)]
    fn initialize() -> Self {
        Self::assemble(
            load(),
            load(),
        )
    }
}

#[cfg(not(test))]
fn main() {
    black_box(State::initialize as *const ());
    black_box(load::<String> as *const ());
    black_box(load::<Vec<String>> as *const ());
}

#[cfg(test)]
use tests::load;

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    thread_local! {
        static FAIL: Cell<Option<&'static str>> = const { Cell::new(None) };
        static TRACE: RefCell<Vec<(&'static str, &'static str)>> = const { RefCell::new(Vec::new()) };
    }

    #[derive(Debug)]
    struct Marker(&'static str);
    impl std::fmt::Display for Marker {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }
    impl std::error::Error for Marker {}
    impl Drop for Marker {
        fn drop(&mut self) {
            TRACE.with_borrow_mut(|events| events.push(("drop", self.0)));
        }
    }

    pub(super) fn load<T: 'static>() -> Cache<T> {
        let kind = if std::any::TypeId::of::<T>() == std::any::TypeId::of::<String>() {
            "ack"
        } else {
            assert_eq!(
                std::any::TypeId::of::<T>(),
                std::any::TypeId::of::<Vec<String>>()
            );
            "ignore"
        };
        TRACE.with_borrow_mut(|events| events.push(("load", kind)));
        assert_ne!(FAIL.get(), Some(kind));
        Cache {
            path: kind.to_owned(),
            values: Vec::new(),
            gate: FlushGate::configured(),
            error: Some(Marker(kind).into()),
            stamp: node115_base::time::from_unix_millis(0).unwrap(),
        }
    }

    #[test]
    fn success_transfers_both_trackers() {
        let state = State::initialize();
        assert_eq!(state.ignore.as_ref().unwrap().path, "ignore");
        assert_eq!(state.ack.as_ref().unwrap().path, "ack");
        assert_eq!(state.label, "N/A (non-production)");
        assert_eq!(state.empty.capacity(), 0);
        assert!(state.first.is_none() && state.second.is_none());
        assert!(!state.flag_a && !state.flag_b);
        assert_eq!(state.counts, (0, 0));
        assert_eq!(
            state.by_number.capacity() + state.by_location.capacity() + state.by_text.capacity(),
            0
        );
        let loaded = [("load", "ignore"), ("load", "ack")];
        TRACE.with_borrow(|events| assert_eq!(events.as_slice(), loaded));
        drop(state);
        assert_eq!(
            TRACE.take(),
            [loaded[0], loaded[1], ("drop", "ignore"), ("drop", "ack")]
        );
    }

    #[test]
    fn first_load_failure_owns_nothing() {
        FAIL.set(Some("ignore"));
        assert!(std::panic::catch_unwind(State::initialize).is_err());
        assert_eq!(TRACE.take(), [("load", "ignore")]);
    }

    #[test]
    fn second_load_failure_releases_first() {
        FAIL.set(Some("ack"));
        assert!(std::panic::catch_unwind(State::initialize).is_err());
        assert_eq!(
            TRACE.take(),
            [("load", "ignore"), ("load", "ack"), ("drop", "ignore")]
        );
    }
}
