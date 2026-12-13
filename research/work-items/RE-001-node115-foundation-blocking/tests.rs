use super::*;
use std::{cell::Cell, panic::catch_unwind, rc::Rc};
use tokio::runtime::Builder;

#[test]
fn outside_the_runtime() {
    for mode in [0, 1, 256, u32::MAX] {
        assert_eq!(perform([&1, &2, &3], mode), [6; 7]);
        assert_eq!(small(&&3, mode), [3; 7]);
        assert_eq!(borrowed::pair(&&4, &&[9][..], mode), [13; 7]);
    }
}

#[test]
fn current_thread_rejects_before_running_work() {
    let rt = Builder::new_current_thread().build().unwrap();
    rt.block_on(async {
        assert_eq!(small(&&7, 0), [7; 7]);
        for mode in [1, 256, u32::MAX] {
            let token = Rc::new(());
            let capture = token.clone();
            let err = catch_unwind(|| run_maybe_blocking(move || capture, mode, block_in_place))
                .unwrap_err();
            assert_eq!(Rc::strong_count(&token), 1);
            let text = err
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| err.downcast_ref::<&str>().copied());
            assert_eq!(
                text,
                Some("can call blocking only when running on the multi-threaded runtime")
            );
        }
        assert_eq!(small(&&8, 0), [8; 7]);
    });
}

#[test]
fn worker_reentry_and_unwind() {
    let rt = Builder::new_multi_thread()
        .worker_threads(1)
        .build()
        .unwrap();
    rt.block_on(async {
        assert_eq!(small(&&9, 1), [9; 7]);
        tokio::spawn(async {
            let count = Cell::new(0);
            let result = run_maybe_blocking(
                || {
                    count.set(count.get() + 1);
                    run_maybe_blocking(
                        || {
                            count.set(count.get() + 1);
                            27
                        },
                        1,
                        block_in_place,
                    )
                },
                1,
                block_in_place,
            );
            assert_eq!((result, count.get()), (27, 2));
            assert!(
                catch_unwind(|| {
                    run_maybe_blocking(|| panic!("work failed"), 1, block_in_place)
                })
                .is_err()
            );
            // Entering another executor directly must be rejected after unwind.
            assert!(catch_unwind(|| tokio::runtime::Handle::current().block_on(async {})).is_err());
            tokio::task::yield_now().await;
            assert_eq!(small(&&10, 1), [10; 7]);
        })
        .await
        .unwrap();
    });
}
