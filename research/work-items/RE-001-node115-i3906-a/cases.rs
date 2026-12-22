// SPDX-License-Identifier: MIT
mod batch;
use batch::*;
use node115_base::lock_id::LockId;
use std::{
    cell::RefCell,
    panic::{AssertUnwindSafe, catch_unwind},
};

thread_local! {
    static TRACE: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

fn mark(event: &str) {
    let depth = LockId::held_locks().len();
    TRACE.with_borrow_mut(|log| log.push(format!("{event}@{depth}")));
}

struct Probe;
impl Release for Probe {
    fn release(tag: u16, body: &mut [u8; 110]) {
        mark(&format!("{}={tag:x}", body[109]));
        if body[0] == 1 {
            panic!("injected element failure");
        }
    }
}

fn inputs(case: &str) -> Batch<Probe> {
    if case == "empty" {
        return Vec::new();
    }
    let mut rows = Vec::with_capacity(7);
    rows.push(Vec::new());
    rows.push(Vec::with_capacity(2));
    let mut id = 0;
    for tags in [
        &[0x1a2, 0x1a1, 0x1a2, 0x1a3][..],
        &[0x1a2],
        &[0, 0xa2, 0xffff, 0x1a2],
    ] {
        let mut row = Vec::with_capacity(6);
        for &tag in tags {
            let mut body = [0; 110];
            body[109] = id;
            body[0] = u8::from(case == "element" && id == 1);
            row.push(Slot::new(tag, body));
            id += 1;
        }
        rows.push(row);
    }
    rows
}

fn main() {
    assert_eq!(size_of::<Slot<Probe>>(), 112);
    assert_eq!(size_of::<Vec<Slot<Probe>>>(), 24);
    for case in [
        "empty", "bypass", "before", "during", "return", "element", "nested",
    ] {
        let mut lock = LockId::new("batch".into());
        lock.deadlock_detection = case != "bypass";
        let mut retained = None;
        let mut run = || {
            let result = catch_unwind(AssertUnwindSafe(|| {
                apply_owned(
                    &lock,
                    inputs(case),
                    || {
                        mark("policy");
                        if matches!(case, "before" | "nested" | "empty") {
                            panic!("injected policy failure");
                        }
                        false
                    },
                    |owned| {
                        mark("apply");
                        assert_eq!(owned[1].len(), 0);
                        assert_eq!(owned[2][0].parts().0, 0x1a2);
                        assert_eq!(owned[4][3].parts().1[109], 8);
                        if case == "element" {
                            drop(owned);
                        } else {
                            retained = Some(owned);
                            if matches!(case, "during" | "bypass") {
                                panic!("injected operation failure");
                            }
                        }
                        [17_u64; 4]
                    },
                )
            }));
            match result {
                Ok(value) => {
                    assert_eq!(value, [17; 4]);
                    mark("return");
                }
                Err(_) => mark("caught"),
            }
        };
        if case == "nested" {
            lock.scoped(run);
        } else {
            run();
        }
        drop(retained);
        assert!(LockId::held_locks().is_empty());
        println!("{case} {}", TRACE.with_borrow_mut(std::mem::take).join(" "));
    }
}
