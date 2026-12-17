//! Periodic refresh of the cached outcome metadata (`abci_state_info_handler.rs:835`, node #115
//! `0x2a6a7e0`).
//!
//! The task waits first, then computes the value and replaces the shared copy, forever. It has no
//! exit and handles no error: only dropping the task stops it.

use std::future::Future;
use std::sync::Arc;

/// Seconds between the end of one refresh and the start of the next (stored at `0x2a6a9ba`).
pub const REFRESH_SECONDS: f64 = 10.0;

/// Runs the refresh loop.
///
/// `store` must replace the cached value under its lock. Readers that already hold the old
/// [`Arc`] keep it.
pub async fn refresh_forever<T, S, C>(
    mut sleep: impl FnMut(f64) -> S,
    mut compute: impl FnMut() -> C,
    mut store: impl FnMut(Arc<T>),
) where
    S: Future<Output = ()>,
    C: Future<Output = T>,
{
    loop {
        sleep(REFRESH_SECONDS).await;
        store(Arc::new(compute().await));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::future::poll_fn;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    /// Ready once `open` is set; consumes the permission.
    fn gate(open: &Cell<bool>) -> impl Future<Output = ()> + '_ {
        poll_fn(|_| {
            if open.replace(false) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
    }

    #[test]
    fn waits_before_the_first_value_and_between_values() {
        let (elapsed, answered) = (Cell::new(false), Cell::new(false));
        let log = RefCell::new(Vec::new());
        let number = Cell::new(0);
        let mut task = pin!(refresh_forever(
            |seconds| {
                log.borrow_mut().push(format!("sleep {seconds}"));
                gate(&elapsed)
            },
            || {
                log.borrow_mut().push("compute".into());
                number.set(number.get() + 1);
                let value = number.get();
                let answer = gate(&answered);
                async move {
                    answer.await;
                    value
                }
            },
            |value| log.borrow_mut().push(format!("store {value}")),
        ));
        let mut context = Context::from_waker(Waker::noop());
        let mut step = || {
            assert!(task.as_mut().poll(&mut context).is_pending());
            std::mem::take(&mut *log.borrow_mut())
        };
        for value in 1..=3 {
            let waiting: &[&str] = if value == 1 { &["sleep 10"] } else { &[] };
            assert_eq!(step(), waiting);
            elapsed.set(true);
            assert_eq!(step(), ["compute"]);
            // Nothing is stored while the value is being computed.
            assert!(step().is_empty());
            answered.set(true);
            assert_eq!(step(), [format!("store {value}"), "sleep 10".into()]);
        }
    }

    #[test]
    fn readers_keep_the_value_they_already_hold() {
        let elapsed = Cell::new(true);
        let cache = RefCell::new(Arc::new(0));
        let reader = Arc::clone(&cache.borrow());
        let mut task = pin!(refresh_forever(
            |_| gate(&elapsed),
            || async { 7 },
            |value| *cache.borrow_mut() = value,
        ));
        let mut context = Context::from_waker(Waker::noop());
        assert!(task.as_mut().poll(&mut context).is_pending());
        assert_eq!((*reader, **cache.borrow()), (0, 7));
    }
}
