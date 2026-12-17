#[path = "recovery.rs"]
mod recovery;
use recovery::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{
    collections::BTreeSet,
    mem::{offset_of, size_of},
    sync::Mutex,
};
static WATCH_OUTER: AtomicUsize = AtomicUsize::new(0);
static WATCH_INNER: AtomicUsize = AtomicUsize::new(0);
static FREED: AtomicUsize = AtomicUsize::new(0);
struct Tracking;
unsafe impl GlobalAlloc for Tracking {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if p as usize == WATCH_OUTER.load(Ordering::Relaxed) {
            FREED.fetch_or(1, Ordering::Relaxed);
        }
        if p as usize == WATCH_INNER.load(Ordering::Relaxed) {
            FREED.fetch_or(2, Ordering::Relaxed);
        }
        System.dealloc(p, l);
    }
}
#[global_allocator]
static ALLOCATOR: Tracking = Tracking;
static CALLS: Mutex<Vec<u8>> = Mutex::new(Vec::new());
static MODE: Mutex<u8> = Mutex::new(0);
#[no_mangle]
fn funding_settle(
    account: *mut Account,
    time: &[u32; 3],
    user: &Address,
    rates: *const u8,
    cross: *mut u64,
    prices: *const u8,
) -> Option<Settlement> {
    let a = unsafe { &mut *account };
    assert_eq!(time, &[7, 8, 9]);
    assert_eq!(rates as usize, 0x1000);
    assert_eq!(prices as usize, 0x2000);
    assert_eq!(cross, &mut a.state[9] as *mut u64);
    assert_eq!(*user, a.user);
    CALLS.lock().unwrap().push(user[19]);
    a.state[9] += 1;
    // Fixture-only writes prove the mapper reloads the outer address after call.
    a.user[0] = 99;
    if *MODE.lock().unwrap() == 1 && user[19] == 3 {
        panic!("fixture unwind");
    }
    if user[19] % 3 == 0 {
        return None;
    }
    let records = if user[19] % 3 == 1 {
        Vec::new()
    } else {
        vec![Record {
            fields: [u64::from(user[19]); 5],
            user: *user,
            time: *time,
        }]
    };
    if *MODE.lock().unwrap() == 1 && user[19] == 2 {
        WATCH_INNER.store(records.as_ptr() as usize, Ordering::Relaxed);
    }
    Some(Settlement {
        records,
        total: i64::from(user[19]),
        largest: if user[19] % 3 == 1 {
            Summary::Absent
        } else {
            Summary::Present(Largest {
                asset: 7,
                notional: 8,
                user: *user,
            })
        },
    })
}
fn address(n: u8) -> Address {
    let mut a = [0; 20];
    a[19] = n;
    a
}
fn account(n: u8) -> Account {
    Account {
        state: [0; 16],
        user: address(n),
    }
}
fn row(n: u8) -> Row {
    Row {
        user: address(n),
        result: Settlement {
            records: Vec::new(),
            total: 17,
            largest: Summary::Absent,
        },
    }
}
fn main() {
    assert_eq!(
        (size_of::<Account>(), offset_of!(Account, user)),
        (152, 128)
    );
    assert_eq!(
        (
            size_of::<Record>(),
            size_of::<Settlement>(),
            size_of::<Option<Settlement>>(),
            size_of::<Row>(),
            size_of::<Folder>()
        ),
        (72, 80, 80, 104, 40)
    );
    assert_eq!(
        (
            offset_of!(Settlement, total),
            offset_of!(Settlement, largest),
            offset_of!(Row, result)
        ),
        (24, 32, 24)
    );
    let mut cases = 0;
    // Includes empty root, leaf and internal BTreeSet nodes, absent keys before,
    // between and after resident keys; order is deliberately not sorted.
    for n in [0, 1, 2, 5, 12, 40, 128] {
        let selected: BTreeSet<_> = (0..n).map(|i| address((i * 2) as u8)).collect();
        for all in [false, true] {
            for len in [0, 1, 2, 7, 33, 127] {
                for reserved in [0, 128] {
                    let mut accounts: Vec<_> = (0..len)
                        .map(|i| account(((i * 43 + 7) % 251) as u8))
                        .collect();
                    let original: Vec<_> = accounts.iter().map(|a| a.user).collect();
                    let expected: Vec<_> = original
                        .iter()
                        .filter(|a| all || selected.contains(*a))
                        .map(|a| a[19])
                        .collect();
                    let context = Context {
                        selected: &selected,
                        all: &all,
                        time: &[7, 8, 9],
                        rates: 0x1000 as _,
                        prices: 0x2000 as _,
                    };
                    let operation = Operation { context: &context };
                    let mut rows = Vec::with_capacity(reserved);
                    rows.push(row(255));
                    CALLS.lock().unwrap().clear();
                    let out = unsafe {
                        funding_collect(
                            &mut accounts,
                            Folder {
                                rows,
                                operation: &operation,
                                carried: 0x1234,
                            },
                        )
                    };
                    assert_eq!(*CALLS.lock().unwrap(), expected);
                    assert_eq!(out.carried, 0x1234);
                    assert!(std::ptr::eq(out.operation, &operation));
                    assert_eq!(out.rows[0].user, address(255));
                    let returned: Vec<_> = out.rows[1..].iter().map(|r| r.user[19]).collect();
                    assert_eq!(
                        returned,
                        expected
                            .iter()
                            .copied()
                            .filter(|n| n % 3 != 0)
                            .collect::<Vec<_>>()
                    );
                    for (a, old) in accounts.iter().zip(&original) {
                        let visited = all || selected.contains(old);
                        assert_eq!(a.state[9], u64::from(visited));
                        assert_eq!(a.user[0], if visited { 99 } else { 0 });
                    }
                    for r in &out.rows[1..] {
                        assert_eq!(r.user[0], 99);
                        assert_eq!(r.result.total, i64::from(r.user[19]));
                        assert_eq!(r.result.records.len(), usize::from(r.user[19] % 3 == 2));
                        match &r.result.largest {
                            Summary::Absent => assert_eq!(r.user[19] % 3, 1),
                            Summary::Present(v) => {
                                assert_eq!((v.asset, v.notional), (7, 8));
                                assert_eq!(v.user[0], 0);
                            }
                        }
                    }
                    cases += 1;
                }
            }
        }
    }
    // Unwind is a fixture callback, never captured target execution. Later
    // accounts remain untouched, while prior and current callback writes survive.
    *MODE.lock().unwrap() = 1;
    CALLS.lock().unwrap().clear();
    std::panic::set_hook(Box::new(|_| {}));
    let mut accounts = vec![account(1), account(2), account(3), account(4)];
    let selected = BTreeSet::new();
    let context = Context {
        selected: &selected,
        all: &true,
        time: &[7, 8, 9],
        rates: 0x1000 as _,
        prices: 0x2000 as _,
    };
    let operation = Operation { context: &context };
    let mut retained = Vec::with_capacity(128);
    retained.push(row(255));
    WATCH_OUTER.store(retained.as_ptr() as usize, Ordering::Relaxed);
    FREED.store(0, Ordering::Relaxed);
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        funding_collect(
            &mut accounts,
            Folder {
                rows: retained,
                operation: &operation,
                carried: 0,
            },
        )
    }));
    assert!(outcome.is_err());
    assert_eq!(FREED.load(Ordering::Relaxed), 3);
    WATCH_OUTER.store(0, Ordering::Relaxed);
    WATCH_INNER.store(0, Ordering::Relaxed);
    assert_eq!(*CALLS.lock().unwrap(), [1, 2, 3]);
    assert_eq!(
        accounts.iter().map(|a| a.state[9]).collect::<Vec<_>>(),
        [1, 1, 1, 0]
    );
    println!("{cases} selection/order/ownership cases and one unwind frontier passed");
}
