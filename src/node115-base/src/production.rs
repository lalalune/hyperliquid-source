//! Production startup at node #115 0x1534ed0. Callers supply the client
//! and system checks. The client age decision uses a supplied sample.
use crate::scheduled::{Task, wait};
use std::future::Future;
use std::time::Duration;

/// Second argument to 0x1565460 on the two client age failure paths.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ClientRestart {
    Stale = 1,
    AgeError = 2,
}

/// Target of a monitor entry. At 0x1567c10 tag 0 takes the direct age
/// call and tag 1 the `find` listing of the tree (0x1501f40).
#[derive(Clone, Debug, PartialEq)]
pub enum WatchedPath {
    File(String),
    Tree(String),
}

impl WatchedPath {
    /// Borrow the target in the form [`crate::fod_age::age`] takes.
    #[must_use]
    pub fn as_target(&self) -> crate::fod_age::FileOrTree<'_> {
        match self {
            Self::File(path) => crate::fod_age::FileOrTree::Path(std::path::Path::new(path)),
            Self::Tree(path) => crate::fod_age::FileOrTree::Tree(std::path::Path::new(path)),
        }
    }
}

/// One 40-byte monitor entry: the target (tag +0x00, path +0x08) and the
/// base age threshold in seconds (+0x20, loaded at 0x156691f).
#[derive(Clone, Debug, PartialEq)]
pub struct Watched {
    pub path: WatchedPath,
    pub max_age_secs: f64,
}

/// The run-client watch list built at 0x1565360 and its twin 0x1568840
/// (vtable 0x63fe5b8 slots +0x18, +0x20 and +0x28). The list is collected
/// in place through a map, so the emptied IntoIter is dropped (0x153e360).
#[must_use]
#[allow(clippy::map_identity)]
pub fn client_watched() -> Vec<Watched> {
    let list = vec![Watched {
        path: WatchedPath::File("/tmp/zip_and_upload_ren".to_string()),
        max_age_secs: 1800.0,
    }];
    list.into_iter().map(|w| w).collect()
}

/// Evaluate the single run-client entry from 0x1565360 once the outer
/// monitor has selected it. Supply elapsed seconds since start and the
/// counter at +0x78. This builder clears +0xa9, enabling threshold scaling.
/// The age callback (e.g. `file_age::fod_age`) is skipped during grace.
/// Returning a reason leaves the restart itself to the caller.
#[must_use]
pub fn client_age_restart<E>(
    elapsed_seconds: f64,
    counter: u64,
    age: impl FnOnce(&str) -> Result<f64, E>,
) -> Option<ClientRestart> {
    let threshold = 1800.0 * counter.saturating_add(1).min(3) as f64;
    // Equality allows sampling at 0x1566dd1 but leaves the client running at 0x1566e03.
    if threshold > elapsed_seconds {
        return None;
    }
    match age("/tmp/zip_and_upload_ren") {
        Err(_) => Some(ClientRestart::AgeError),
        Ok(seconds) if seconds > threshold => Some(ClientRestart::Stale),
        Ok(_) => None,
    }
}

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

/// On the monitor path through 0x156661c, use the fresh UTC sample
/// (whole seconds since midnight). At 0x1566866 minute zero skips the
/// client table entirely, before any elapsed-time or file-age checks
/// for its entries.
#[must_use]
pub fn client_age_window_open(utc_seconds_since_midnight: u32) -> bool {
    utc_seconds_since_midnight % 3_600 >= 60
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
