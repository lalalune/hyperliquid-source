// Synthetic calls only. Observe work at entry so rejection cannot pass by
// doing the computation first and panicking afterwards.
use super::*;
use std::{cell::Cell, panic::catch_unwind};
use tokio::runtime::{Builder, Handle};

thread_local! {
    static COUNT: Cell<usize> = const { Cell::new(0) };
    static FAIL: Cell<bool> = const { Cell::new(false) };
    static NEST: Cell<bool> = const { Cell::new(false) };
}

pub(super) fn observe() {
    COUNT.set(COUNT.get() + 1);
    if FAIL.replace(false) {
        panic!("synthetic checkpoint fault");
    }
    if NEST.replace(false) {
        assert_eq!(linked(1, 42), EXPECTED);
    }
}

const BACKING: &[u8] = b"\x81\xa6height\x2aoutside";
const EXPECTED: &str = "08347eacd591cca8d88e87cda875d7613bd1335081a915bf83f22a0379c288f9";

fn linked(mode: u32, height: u64) -> String {
    let record = Inputs {
        bytes: &BACKING[..9],
        raw: &std::array::from_fn(|n| n as u8),
        height: &height,
    };
    checkpoint(record, mode)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn outside_and_nested_calls() {
    COUNT.set(0);
    for mode in [0, 1, 256, u32::MAX] {
        assert_eq!(linked(mode, u64::MAX), EXPECTED);
    }
    assert_eq!(COUNT.get(), 4);
}

#[test]
fn single_thread_refuses_before_work() {
    Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(async {
            COUNT.set(0);
            for mode in [1, 256, u32::MAX] {
                let error = catch_unwind(|| linked(mode, 0)).unwrap_err();
                assert_eq!(
                    error
                        .downcast_ref::<String>()
                        .map(String::as_str)
                        .or_else(|| error.downcast_ref::<&str>().copied()),
                    Some("can call blocking only when running on the multi-threaded runtime")
                );
                assert_eq!(COUNT.get(), 0);
            }
            assert_eq!(linked(0, 0), EXPECTED);
            assert_eq!(COUNT.get(), 1);
        });
}

#[test]
fn worker_reentry_then_unwind_and_reuse() {
    let rt = Builder::new_multi_thread()
        .worker_threads(1)
        .build()
        .unwrap();
    rt.block_on(async {
        assert_eq!(linked(1, 42), EXPECTED);
        tokio::spawn(async {
            COUNT.set(0);
            NEST.set(true);
            assert_eq!(linked(1, 42), EXPECTED);
            assert_eq!(COUNT.get(), 2);
            FAIL.set(true);
            let err = catch_unwind(|| linked(1, 42)).unwrap_err();
            assert_eq!(
                err.downcast_ref::<&str>(),
                Some(&"synthetic checkpoint fault")
            );
            assert_eq!(COUNT.get(), 3);
            assert!(catch_unwind(|| Handle::current().block_on(async {})).is_err());
            assert_eq!(linked(1, 42), EXPECTED);
            assert_eq!(COUNT.get(), 4);
            tokio::task::yield_now().await;
            assert_eq!(linked(1, 42), EXPECTED);
        })
        .await
        .unwrap();
    });
}
