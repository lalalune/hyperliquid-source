// MIT. Test-only callbacks stand for the opaque releases. No target execution.
use super::*;
use std::{cell::Cell, panic::{catch_unwind, AssertUnwindSafe}};

thread_local! {
    static TRACE: Cell<u64> = const { Cell::new(0) };
    static FAIL: Cell<u64> = const { Cell::new(0) };
}

fn event(id: u64) {
    TRACE.set(10 * TRACE.get() + id);
    if FAIL.get() == id {
        panic!("injected single release failure");
    }
}

fn payload(n: usize, tree: bool, log: bool) -> Watch {
    let rows = (0..n).map(|i| ([i as u8; 20], [7; 20]));
    let map = if tree {
        Map::Tree(rows.collect())
    } else {
        Map::Flat(rows.collect(), 0)
    };
    let logger = log.then(|| Logger {
        table: Index((0..n as u64).map(|i| ([i; 3], [1; 3])).collect(), [0; 3]),
        writer: Writer(0, UnsafeCell::new(Release([4; 21], event))),
        flag: Flag(true, 1),
        time: Duration::new(0, if n == 0 { 0 } else { 999_999_999 }),
    });
    Watch {
        map: End(UnsafeCell::new(map), [0; 2], false),
        name: UnsafeCell::new(Start([0; 2], "x".repeat(n))),
        registration: up::Registration([1; 4], event),
        first: Release([2; 84], event),
        second: Release([3; 84], event),
        extra: Extra([0; 2], NonZeroU64::MIN),
        log: UnsafeCell::new(logger),
    }
}

#[test]
fn last_owner_and_unwind() {
    // The verifier derives these event orders from the normal calls and LSDA pads.
    let mut total = 0;
    for line in include_str!("paths.txt").lines() {
        let mut row = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let (log, fail, expected) = (row.next().unwrap(), row.next().unwrap(), row.next().unwrap());
        for tree in [false, true] {
            for n in [0, 1, 11, 12, 127] {
                for retain in [false, true] {
                    TRACE.set(0);
                    FAIL.set(fail);
                    let owner = Arc::new(payload(n, tree, log != 0));
                    let weak = retain.then(|| Arc::downgrade(&owner));
                    release(owner.clone());
                    assert_eq!(TRACE.get(), 0);
                    assert_eq!(Arc::strong_count(&owner), 1);
                    let result = catch_unwind(AssertUnwindSafe(|| release(owner)));
                    assert_eq!(result.is_err(), fail != 0);
                    assert_eq!(TRACE.get(), expected, "order at failing event {fail}");
                    if let Some(w) = weak {
                        assert!(w.upgrade().is_none());
                    }
                    total += 1;
                }
            }
        }
    }
    assert_eq!(total, 180);
}
