//! Production startup at node #115 0x1534ed0. Callers supply the client
//! and system checks. This module only starts and schedules their work.
use crate::scheduled::{Task, wait};
use std::future::Future;
use std::time::Duration;

/// Detach the client thread before submitting the named periodic monitor.
/// The startup byte reaches the client unchanged. Supply the same named
/// launch path as [`crate::scheduled::launch`].
///
/// # Panics
/// Thread creation failure is fatal to the spawning task. The periodic
/// task also propagates timer construction and polling failures.
pub fn start<W: Future<Output = ()> + Send + 'static>(
    mode: u8,
    client: impl FnOnce(u8) + Send + 'static,
    check: impl Fn() + Clone + Send + 'static,
    timer: impl Fn(Duration) -> W + Copy + Send + 'static,
    launch: impl FnOnce(&str, bool, Task),
) {
    drop(std::thread::spawn(move || client(mode)));
    named(
        "monitor disk and api_secrets",
        periodic(check, timer),
        launch,
    );
}

#[inline(never)]
pub(crate) fn named(
    name: &str,
    task: impl Future<Output = ()> + Send + 'static,
    launch: impl FnOnce(&str, bool, Task),
) {
    launch(name, true, Box::pin(task));
}

// 0x15d5b00 starts a check before the first delay. Dropping the handle
// allows successive checks to overlap if one takes more than ten minutes.
pub(crate) fn periodic<W: Future<Output = ()>>(
    check: impl Fn() + Clone + Send + 'static,
    timer: impl Fn(Duration) -> W + Copy,
) -> impl Future<Output = ()> {
    async move {
        loop {
            drop(std::thread::spawn(check.clone()));
            wait(600.0, timer).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::poll_fn;
    use std::sync::mpsc::channel;
    use std::task::{Context, Poll, Waker};

    #[test]
    fn client_runs_without_polling_and_checks_repeat_only_when_ready() {
        let (client_tx, client_rx) = channel();
        let (check_tx, check_rx) = channel();
        let (launch_tx, launch_rx) = channel();
        start(
            3,
            move |mode| client_tx.send(mode).unwrap(),
            move || check_tx.send(()).unwrap(),
            |duration| {
                assert_eq!(duration, Duration::from_secs(600));
                let mut first = true;
                poll_fn(move |_| {
                    if std::mem::take(&mut first) {
                        Poll::Pending
                    } else {
                        Poll::Ready(())
                    }
                })
            },
            |name, trace, task| {
                assert_eq!(name, "monitor disk and api_secrets");
                assert!(trace);
                launch_tx.send(task).unwrap();
            },
        );
        let timeout = Duration::from_secs(5);
        let mut task = launch_rx.recv_timeout(timeout).unwrap();
        assert_eq!(client_rx.recv_timeout(timeout).unwrap(), 3);
        assert!(check_rx.try_recv().is_err());
        let mut context = Context::from_waker(Waker::noop());
        for _ in 0..2 {
            assert!(task.as_mut().poll(&mut context).is_pending());
            check_rx.recv_timeout(timeout).unwrap();
        }
        drop(task);
        assert!(matches!(
            check_rx.recv_timeout(timeout),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
        ));
    }
}
