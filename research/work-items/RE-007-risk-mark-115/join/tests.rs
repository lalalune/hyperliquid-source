// A fresh thread enters through the global registry. A pool worker is already
// registered when it calls join_context. Both must return the ordered pair.
#[test]
fn dispatch_from_fresh_thread_and_current_worker() {
    let fresh = std::thread::spawn(|| rayon::join_context(|_| 8, |_| 13));
    assert_eq!(fresh.join().unwrap(), (8, 13));
    for n in [1, 2] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build()
            .unwrap();
        let pair = pool.install(|| rayon::join_context(|_| 21, |_| 34));
        assert_eq!(pair, (21, 34));
    }
}

#[test]
fn left_and_right_unwind_await_sibling_before_resuming() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    for n in [1, 2] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build()
            .unwrap();
        for (left, right, expected) in [
            (true, false, "left"),
            (false, true, "right"),
            (true, true, "left"),
        ] {
            let ran = AtomicUsize::new(0);
            let failure = pool.install(|| {
                catch_unwind(|| {
                    rayon::join_context(
                        |_| {
                            ran.fetch_add(1, Ordering::SeqCst);
                            if left {
                                panic!("left");
                            }
                        },
                        |_| {
                            ran.fetch_add(2, Ordering::SeqCst);
                            if right {
                                panic!("right");
                            }
                        },
                    )
                })
            });
            assert_eq!(ran.load(Ordering::SeqCst), 3);
            assert_eq!(*failure.unwrap_err().downcast::<&str>().unwrap(), expected);
        }
    }
}
