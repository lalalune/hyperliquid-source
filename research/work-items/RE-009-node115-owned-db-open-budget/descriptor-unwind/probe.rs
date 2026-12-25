use db::family::{FamilyDescriptor, PreparedFamilies};
use db::resources::RetainedOptions;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let mut total = 0;
    let mut failed = 0;
    for n in [1, 2, 7, 16, 33] {
        for bad in 0..n {
            for explicit in [false, true] {
                let base = RetainedOptions::<(), ()> {
                    environment: None,
                    primary_cache: None,
                    block: None,
                };
                let owners: Vec<_> = (0..n).map(|_| Arc::new(())).collect();
                let mut rows: Vec<_> = (0..n)
                    .map(|i| FamilyDescriptor {
                        retained: RetainedOptions {
                            environment: Some(owners[i].clone()),
                            ..base.clone()
                        },
                        native: 100 + i,
                        name: if i == bad {
                            format!("bad{i}\0x")
                        } else {
                            format!("cf{i}")
                        },
                    })
                    .collect();
                if explicit {
                    rows.push(FamilyDescriptor {
                        retained: base.clone(),
                        name: "default".into(),
                        native: 100 + n,
                    });
                }
                let prepared = PreparedFamilies::prepare(&base, rows, || Some(100 + n));
                let mut releases = Vec::new();
                let mut called = false;
                let result = catch_unwind(AssertUnwindSafe(|| {
                    prepared.open_database::<()>(
                        b"fixture",
                        || unreachable!(),
                        |_, _, _, _| {
                            called = true;
                            Ok(1)
                        },
                        |word| {
                            let i = releases.len();
                            let order = owners.iter().enumerate().all(|(j, owner)| {
                                Arc::strong_count(owner) == if j < i { 2 } else { 3 }
                            });
                            releases.push((word, order));
                        },
                    )
                }));
                assert!(result.is_err() && !called);
                assert!(owners.iter().all(|owner| Arc::strong_count(owner) == 1));
                let expected: Vec<_> = (100..=100 + n).map(|word| (word, true)).collect();
                if releases != expected {
                    if failed == 0 {
                        println!("n={n} bad={bad} explicit={explicit} got={releases:?} expected={expected:?}");
                    }
                    failed += 1;
                }
                total += 1;
            }
        }
    }
    println!("descriptor cleanup cases={total} failed={failed}");
    assert_eq!(failed, 0);
}
