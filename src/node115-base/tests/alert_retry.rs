#![cfg(feature = "tokio-supervision")]

use anyhow::Result;
use node115_base::alert_retry::retry_alert;
use std::cell::Cell;
use std::future::{Future, pending, ready};
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

#[test]
fn an_immediate_success_never_constructs_a_timer() {
    let attempts = Cell::new(0);
    let mut task = pin!(retry_alert(|| {
        attempts.set(attempts.get() + 1);
        ready(Ok(()))
    }));
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(attempts.get(), 0);
    assert!(matches!(task.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
    assert_eq!(attempts.get(), 1);
}

#[test]
fn cancel_first_request_drops_only_the_active_attempt() {
    let held = Arc::new(());
    let mut task = Box::pin(retry_alert(|| {
        let guard = held.clone();
        async move {
            let _guard = guard;
            pending::<Result<()>>().await
        }
    }));
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..2 {
        assert!(task.as_mut().poll(&mut cx).is_pending());
        assert_eq!(Arc::strong_count(&held), 2);
    }
    drop(task);
    assert_eq!(Arc::strong_count(&held), 1);
}

#[test]
fn cancel_timer_releases_the_last_error_without_retrying() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let _runtime = rt.enter();
    let held = Arc::new("request failed");
    let attempts = Cell::new(0);
    let mut task = Box::pin(retry_alert(|| {
        attempts.set(attempts.get() + 1);
        ready(Err(anyhow::Error::msg(held.clone())))
    }));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(task.as_mut().poll(&mut cx).is_pending());
    assert_eq!(Arc::strong_count(&held), 2);
    drop(task);
    assert_eq!(Arc::strong_count(&held), 1);
    assert_eq!(attempts.get(), 1);
}
