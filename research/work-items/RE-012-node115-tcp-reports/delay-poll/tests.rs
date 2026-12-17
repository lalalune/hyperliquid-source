use super::*;
use std::{cell::RefCell, future::poll_fn, task::Waker};

thread_local! {
    static LOG: RefCell<Vec<Duration>> = const { RefCell::new(Vec::new()) };
}

pub(super) unsafe fn start(interval: Duration) -> impl Future<Output = ()> {
    LOG.with_borrow_mut(|events| events.push(interval));
    let mut first = true;
    poll_fn(move |_| {
        if std::mem::take(&mut first) {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
}

#[test]
fn observer_rearms_in_the_ready_poll() {
    for seconds in [1u64, 30] {
        let mut task = Box::into_pin(erase(seconds as f64));
        let mut cx = Context::from_waker(Waker::noop());
        for n in 1..=3 {
            assert!(task.as_mut().poll(&mut cx).is_pending());
            LOG.with_borrow(|events| assert_eq!(*events, vec![Duration::from_secs(seconds); n]));
        }
        drop(task);
        LOG.with_borrow_mut(Vec::clear);
    }
}

#[test]
fn zero_bypasses_but_tiny_nonzero_constructs() {
    let mut cx = Context::from_waker(Waker::noop());
    for value in [0.0, -0.0] {
        assert!(Box::pin(delay(value)).as_mut().poll(&mut cx).is_ready());
    }
    for value in [f64::MIN_POSITIVE, 0.5, 600.] {
        let mut task = Box::pin(delay(value));
        assert!(task.as_mut().poll(&mut cx).is_pending());
        assert!(task.as_mut().poll(&mut cx).is_ready());
    }
    LOG.with_borrow(|events| {
        assert_eq!(
            *events,
            [
                Duration::ZERO,
                Duration::from_millis(500),
                Duration::from_secs(600)
            ]
        )
    });
}

#[test]
fn conversion_failure_precedes_timer() {
    for value in [-1., f64::NAN, f64::INFINITY, 18446744073709551616.] {
        assert!(
            std::panic::catch_unwind(|| {
                let mut cx = Context::from_waker(Waker::noop());
                let _ = Box::pin(delay(value)).as_mut().poll(&mut cx);
            })
            .is_err()
        );
    }
    LOG.with_borrow(|events| assert!(events.is_empty()));
}
