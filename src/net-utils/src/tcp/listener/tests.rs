use super::*;
use std::{
    cell::{Cell, RefCell},
    future::{pending, poll_fn, ready},
    net::{Ipv4Addr, SocketAddrV4},
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

#[derive(Debug)]
struct Failed(Arc<AtomicUsize>);

impl std::fmt::Display for Failed {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("occupied")
    }
}

impl std::error::Error for Failed {}

impl Drop for Failed {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn retry_retains_error_and_delay_until_ready_then_binds_again() {
    let attempts = Cell::new(0);
    let drops = Arc::new(AtomicUsize::new(0));
    let waits = RefCell::new(Vec::new());
    let awake = Cell::new(false);
    let mut cx = Context::from_waker(Waker::noop());
    let retry = AsyncSleepRetry::bind(|| {
        let index = attempts.get();
        assert_eq!(drops.load(Ordering::SeqCst), index);
        attempts.set(index + 1);
        ready(if index == 2 {
            Ok(17)
        } else {
            Err(Error::new(Failed(drops.clone())))
        })
    });
    let mut f = pin!(retry.retry(usize::MAX,
        |seconds| {
            waits.borrow_mut().push(seconds);
            poll_fn(|_| {
                if awake.replace(false) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
        },
        |message| {
            let index = waits.borrow().len();
            assert_eq!(message, format!("AsyncSleepRetry::retry desc=[NodePort::listen] n_tries={index} failed: occupied"));
        }
    ));
    for n in 1..=2 {
        assert!(f.as_mut().poll(&mut cx).is_pending());
        assert!(f.as_mut().poll(&mut cx).is_pending());
        assert_eq!(attempts.get(), n);
        assert_eq!(drops.load(Ordering::SeqCst), n - 1);
        awake.set(true);
    }
    assert!(matches!(f.as_mut().poll(&mut cx), Poll::Ready(Ok(17))));
    assert_eq!(drops.load(Ordering::SeqCst), 2);
    assert_eq!(*waits.borrow(), [2.0, 2.0]);
}

#[test]
fn cancellation_while_waiting_releases_the_failed_attempt_once() {
    let drops = Arc::new(AtomicUsize::new(0));
    {
        let retry =
            AsyncSleepRetry::bind(|| ready(Err::<(), _>(Error::new(Failed(drops.clone())))));
        let mut f = pin!(retry.retry(1, |_| pending(), |_| {}));
        assert!(
            f.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(drops.load(Ordering::SeqCst), 0);
    }
    assert_eq!(drops.load(Ordering::SeqCst), 1);
}

#[test]
fn suspended_operation_is_not_recreated_or_charged_as_a_failure() {
    let created = Cell::new(0);
    let mut cx = Context::from_waker(Waker::noop());
    let retry = AsyncSleepRetry::bind(|| {
        created.set(created.get() + 1);
        let mut first = true;
        poll_fn(move |_| {
            if std::mem::take(&mut first) {
                Poll::Pending
            } else {
                Poll::Ready(Ok(7))
            }
        })
    });
    let mut f = pin!(retry.retry(
        2,
        |_| -> std::future::Ready<()> { panic!("unexpected retry") },
        |_| panic!("pending is not failure")
    ));
    assert!(f.as_mut().poll(&mut cx).is_pending());
    assert!(matches!(f.as_mut().poll(&mut cx), Poll::Ready(Ok(7))));
    assert_eq!(created.get(), 1);
}

#[test]
fn exhaustion_uses_last_zero_based_diagnostic_after_the_last_wait() {
    for count in [0_usize, 1, 3] {
        let waits = Cell::new(0);
        let retry = AsyncSleepRetry::bind(|| ready(Err::<(), _>(Error::msg("occupied"))));
        let mut f = pin!(retry.retry(
            count,
            |seconds| {
                assert_eq!(seconds, 2.0);
                waits.set(waits.get() + 1);
                ready(())
            },
            |_| {}
        ));
        let Poll::Ready(Err(err)) = f.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
            panic!("expected exhaustion");
        };
        assert_eq!(waits.get(), count.max(1));
        assert_eq!(
            err.to_string(),
            format!(
                "async_sleep_retry retries exhausted: AsyncSleepRetry::retry desc=[NodePort::listen] n_tries={} failed: occupied @@ [n_retries: {count}]",
                count.saturating_sub(1)
            )
        );
    }
}

#[test]
fn exhaustion_limits_the_prefixed_reason_to_ten_thousand_bytes() {
    const PREFIX: &str = "async_sleep_retry retries exhausted: ";
    let room = 10_000 - PREFIX.len();
    let text = |reason: &str| exhausted(reason, 3).to_string();
    let short = "x".repeat(room - 1);
    assert_eq!(text(&short), format!("{PREFIX}{short} @@ [n_retries: 3]"));
    // 0x2600659 tests for zero bytes left, so an exact fit is also marked.
    let full = "x".repeat(room);
    let limited = format!("{PREFIX}{full}[...] @@ [n_retries: 3]");
    assert_eq!(text(&full), limited);
    assert_eq!(text(&format!("{full}y")), limited);
    // A character crossing the limit is dropped whole.
    assert_eq!(
        text(&format!("{short}\u{e9}")),
        format!("{PREFIX}{short}[...] @@ [n_retries: 3]")
    );
}

#[test]
fn zero_bypasses_timer_and_invalid_seconds_panic_before_wait() {
    for seconds in [0.0, -0.0] {
        let mut future = pin!(sleep_seconds(seconds));
        assert!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
        );
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    for seconds in [-1.0, f64::NAN, f64::INFINITY] {
        assert!(std::panic::catch_unwind(|| runtime.block_on(sleep_seconds(seconds))).is_err());
    }
}

#[test]
fn loopback_first_attempt_and_cancellation_after_address_in_use() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let first = listen(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into()).await;
        let address = first.local_addr().unwrap();
        assert!(address.ip().is_loopback());
        assert_ne!(address.port(), 0);
        {
            let mut another = pin!(listen(address));
            assert!(
                another
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        drop(first);
        assert_eq!(
            TcpListener::bind(address)
                .await
                .unwrap()
                .local_addr()
                .unwrap(),
            address
        );
    });
}

#[test]
fn cancellation_drops_the_suspended_delay_before_the_retained_error() {
    struct Waiting {
        errors: Arc<AtomicUsize>,
        cancelled: Arc<AtomicUsize>,
    }
    impl Drop for Waiting {
        fn drop(&mut self) {
            assert_eq!(self.errors.load(Ordering::SeqCst), 0);
            self.cancelled.fetch_add(1, Ordering::SeqCst);
        }
    }

    let errors = Arc::new(AtomicUsize::new(0));
    let cancelled = Arc::new(AtomicUsize::new(0));
    {
        let retry =
            AsyncSleepRetry::bind(|| ready(Err::<(), _>(Error::new(Failed(errors.clone())))));
        let delay = |_| {
            let waiting = Waiting {
                errors: errors.clone(),
                cancelled: cancelled.clone(),
            };
            async move {
                pending::<()>().await;
                drop(waiting);
            }
        };
        let mut future = pin!(retry.retry(1, delay, |_| {}));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(future.as_mut().poll(&mut cx).is_pending());
        assert_eq!(cancelled.load(Ordering::SeqCst), 0);
    }
    assert_eq!(cancelled.load(Ordering::SeqCst), 1);
    assert_eq!(errors.load(Ordering::SeqCst), 1);
}

#[test]
fn occupied_loopback_address_is_retried_after_two_seconds() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(async {
            let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let address = occupied.local_addr().unwrap();
            let mut retry = pin!(crate::tcp::incoming::Listener::bind(address));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(retry.as_mut().poll(&mut cx).is_pending());
            drop(occupied);
            tokio::time::advance(Duration::from_millis(1999)).await;
            assert!(retry.as_mut().poll(&mut cx).is_pending());
            tokio::time::advance(Duration::from_millis(1)).await;
            tokio::task::yield_now().await;
            let Poll::Ready(listener) = retry.as_mut().poll(&mut cx) else {
                panic!("second bind was not ready after two seconds");
            };
            assert_eq!(listener.local_addr().unwrap(), address);
        });
}
