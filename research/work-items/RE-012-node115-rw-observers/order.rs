//! Synthetic calls on the reconstructed lock. Only the draw is instrumented.
#![forbid(unsafe_code)]
#![allow(dead_code)]
mod ip_semaphore;
mod rw_lock;

use rw_lock::{ProfiledRwLock, ReadSite};
use std::cell::{Cell, RefCell};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

thread_local! {
    static ACTIVE: RefCell<Option<Arc<ProfiledRwLock<u64>>>> = const {RefCell::new(None)};
    static DRAWS: Cell<usize> = const {Cell::new(0)};
}

fn draw(divisor: NonZeroUsize) -> bool {
    assert_eq!(divisor.get(), 50);
    ACTIVE.with_borrow(|slot| {
        let lock = slot.as_ref().unwrap();
        assert!(lock.exclusive_available(), "draw while held");
        assert_eq!(lock.minute_count(), 0, "draw after counter");
    });
    DRAWS.set(DRAWS.get() + 1);
    DRAWS.get().is_multiple_of(2)
}

fn main() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let _guard = runtime.enter();
    for kind in ["default", "tracked", "disabled"] {
        for op in ["read", "write"] {
            let lock = Arc::new(match kind {
                "default" => ProfiledRwLock::new("peers", 41),
                "tracked" => ProfiledRwLock::with_tracking("peers", 41, Duration::from_secs(60)),
                _ => ProfiledRwLock::with_thresholds("peers", 41, None, None, false),
            });
            ACTIVE.set(Some(lock.clone()));
            let before = DRAWS.get();
            let answer = if op == "read" {
                lock.compute_read(ReadSite::Named("sample"), |v| {
                    assert!(!lock.exclusive_available());
                    *v + 1
                })
            } else {
                lock.compute_write(|v| {
                    assert!(!lock.exclusive_available());
                    *v += 1;
                    *v
                })
                .0
            };
            let draws = DRAWS.get() - before;
            assert_eq!(answer, 42);
            assert_eq!(draws, usize::from(kind != "disabled"));
            assert_eq!(lock.minute_count(), 1);
            println!(
                "{kind} {op} result={answer} draws={draws} minute={}",
                lock.minute_count()
            );
            ACTIVE.set(None);
        }
    }
}
