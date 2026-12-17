//! Node #115, base/src/lu.rs. Termination reports for long-lived tasks.
//! The caller supplies the warning sink and exit hook.
use crate::scheduled::wait;
use std::any::Any;
use std::fmt::Arguments;
use std::future::Future;
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tokio::sync::oneshot::{Receiver, Sender, channel};

pub type Reporter = Box<dyn FnOnce(String) + Send>;

// Keep the concrete capture alive until the worker branches at 0x15d6870.
// A panic while creating the span drops it before any trait-object handoff.
macro_rules! make_reporter {
    ($name:expr, $tx:ident) => {{
        let name = $name.to_owned();
        Box::new(move |err: String| {
            $tx.send(format!(
                "crashing process because tokio_spawn_forever ended, name={name} err={err}"
            ))
            .unwrap()
        })
    }};
}
pub(crate) use make_reporter;

/// Build the one-use callback at 0x15d8530. Dropping it without calling
/// it closes the channel, which also wakes the watcher.
///
/// # Panics
/// Invoking the callback after its receiver is dropped panics.
pub fn reporter(name: &str) -> (Reporter, Receiver<String>) {
    let (tx, rx) = channel();
    let report = make_reporter!(name, tx);
    (report, rx)
}

/// Detach the watcher shared by the thread and Tokio launchers at
/// 0x15d60b0. Both delivery and cancellation start the same grace period.
/// The warning sink receives the inner message before timestamping.
///
/// # Panics
/// Requires a Tokio runtime. The node supplies its normal sleep timer
/// and a non-returning exit hook at 0x15d6070.
pub fn crasher<W: Future<Output = ()> + Send + 'static>(
    kind: &'static str,
    name: &str,
    rx: Receiver<String>,
    warn: impl FnOnce(Arguments<'_>) + Send + 'static,
    timer: impl FnOnce(Duration) -> W + Send + 'static,
    exit: impl FnOnce(i32) + Send + 'static,
) {
    let owned = name.to_owned();
    let _label = format!("Crasher: {name}");
    drop(tokio::spawn(async move {
        let result = rx.await;
        warn(format_args!(
            "{kind} crashing process name={owned}:\n{result:?}"
        ));
        wait(20.0, timer).await;
        exit(1);
    }));
}

fn panic_message(payload: Box<dyn Any + Send>) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(move || format!("{payload:?}"))
}

// Capture the join handle by value, keeping it live across each wait.
fn monitor<W: Future<Output = ()>>(
    thread: JoinHandle<()>,
    tx: Sender<String>,
    timer: impl Fn(Duration) -> W + Copy,
) -> impl Future<Output = ()> {
    async move {
        while !thread.is_finished() {
            wait(1.0, timer).await;
        }
        match thread.join() {
            Ok(()) => tx
                .send("crashing because thread_spawn_forever ended".to_owned())
                .unwrap(),
            Err(panic) => {
                let err = panic_message(panic);
                tx.send(format!(
                    "crashing because thread_spawn_forever ended with error, err={err}"
                ))
                .unwrap()
            }
        }
    }
}

/// Spawn the thread, then its monitor, then the exit watcher. Only the
/// OS thread name includes the optional parent prefix at 0x15d63c0.
///
/// # Panics
/// Requires a Tokio runtime with time enabled. An invalid thread name or
/// failure to start the thread panics.
pub fn spawn_thread(
    name: &str,
    task: Box<dyn FnOnce() + Send>,
    warn: impl FnOnce(Arguments<'_>) + Send + 'static,
    exit: impl FnOnce(i32) + Send + 'static,
) {
    let description = thread::current()
        .name()
        .map_or_else(|| name.to_owned(), |parent| format!("{parent}:{name}"));
    let handle = thread::Builder::new()
        .name(description)
        .spawn(task)
        .expect("failed to spawn thread");
    let (tx, rx) = channel();
    drop(tokio::spawn(monitor(handle, tx, tokio::time::sleep)));
    crasher(
        "thread_spawn_forever",
        name,
        rx,
        warn,
        tokio::time::sleep,
        exit,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::task::{Context, Poll, Waker};

    #[test]
    fn only_named_parents_prefix_the_worker_name() {
        for parent in [None, Some("root"), Some("")] {
            let mut builder = thread::Builder::new();
            if let Some(name) = parent {
                builder = builder.name(name.to_owned());
            }
            builder
                .spawn(move || {
                    // Enter without polling. Only the worker runs in this test.
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .build()
                        .unwrap();
                    let _guard = runtime.enter();
                    let (tx, rx) = std::sync::mpsc::channel();
                    spawn_thread(
                        "a:b",
                        Box::new(move || {
                            tx.send(thread::current().name().unwrap().to_owned())
                                .unwrap();
                        }),
                        |_| panic!("unexpected poll"),
                        |_| panic!("unexpected exit"),
                    );
                    let expected = match parent {
                        None => "a:b",
                        Some("") => ":a:b",
                        Some(_) => "root:a:b",
                    };
                    assert_eq!(rx.recv().unwrap(), expected);
                })
                .unwrap()
                .join()
                .unwrap();
        }
    }

    #[test]
    fn reporter_owns_the_name_and_requires_a_live_receiver() {
        let (send, mut rx) = reporter(&String::from("α\nβ"));
        send("error=\0".into());
        assert_eq!(
            rx.try_recv().unwrap(),
            "crashing process because tokio_spawn_forever ended, name=α\nβ err=error=\0"
        );
        let (send, rx) = reporter("");
        drop(rx);
        assert!(catch_unwind(AssertUnwindSafe(|| send(String::new()))).is_err());
    }

    #[test]
    fn both_channel_outcomes_warn_before_waiting_and_exiting() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        for delivered in [true, false] {
            runtime.block_on(async move {
                let (tx, rx) = channel();
                let (warning, mut log) = channel();
                let (started, mut delay) = channel();
                let (release, gate) = channel();
                let (exit, mut status) = channel();
                crasher(
                    "tokio_spawn_forever",
                    "a",
                    rx,
                    move |msg| warning.send(msg.to_string()).unwrap(),
                    move |duration| async move {
                        started.send(duration).unwrap();
                        gate.await.unwrap();
                    },
                    move |code| exit.send(code).unwrap(),
                );
                tokio::task::yield_now().await;
                assert_eq!(
                    log.try_recv(),
                    Err(tokio::sync::oneshot::error::TryRecvError::Empty)
                );
                if delivered {
                    tx.send("stop\n".into()).unwrap();
                } else {
                    drop(tx);
                }
                tokio::task::yield_now().await;
                let suffix = if delivered {
                    "Ok(\"stop\\n\")"
                } else {
                    "Err(RecvError(()))"
                };
                assert_eq!(
                    log.try_recv().unwrap(),
                    format!("tokio_spawn_forever crashing process name=a:\n{suffix}")
                );
                assert_eq!(delay.try_recv().unwrap(), Duration::from_secs(20));
                assert_eq!(
                    status.try_recv(),
                    Err(tokio::sync::oneshot::error::TryRecvError::Empty)
                );
                release.send(()).unwrap();
                assert_eq!(status.await.unwrap(), 1);
            });
        }
    }

    #[test]
    fn running_thread_gets_one_second_waits() {
        let (resume, blocked) = std::sync::mpsc::channel();
        let handle = thread::spawn(move || blocked.recv().unwrap());
        let (tx, mut rx) = channel();
        let count = std::cell::Cell::new(0);
        let timer = |d| {
            assert_eq!(d, Duration::from_secs(1));
            count.set(count.get() + 1);
            let mut pending = true;
            std::future::poll_fn(move |_| {
                if std::mem::take(&mut pending) {
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
        };
        let mut task = std::pin::pin!(monitor(handle, tx, timer));
        let mut cx = Context::from_waker(Waker::noop());
        for n in 1..=2 {
            assert!(task.as_mut().poll(&mut cx).is_pending());
            assert_eq!(count.get(), n);
        }
        resume.send(()).unwrap();
        while task.as_mut().poll(&mut cx).is_pending() {
            thread::yield_now();
        }
        assert_eq!(
            rx.try_recv().unwrap(),
            "crashing because thread_spawn_forever ended"
        );
    }

    #[test]
    fn completed_thread_joins_immediately_and_formats_panic_payload() {
        for (payload, expected) in [
            (Box::new("borrowed") as Box<dyn Any + Send>, "borrowed"),
            (Box::new(String::from("owned")), "owned"),
            (Box::new(17u32), "Any { .. }"),
        ] {
            let handle = thread::spawn(move || std::panic::resume_unwind(payload));
            while !handle.is_finished() {
                thread::yield_now();
            }
            let (tx, mut rx) = channel();
            let mut task = std::pin::pin!(monitor(handle, tx, |_| -> std::future::Ready<()> {
                panic!("unexpected wait")
            }));
            assert!(
                task.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_ready()
            );
            assert_eq!(
                rx.try_recv().unwrap(),
                format!("crashing because thread_spawn_forever ended with error, err={expected}")
            );
        }
    }
}
