//! Named task launch and scheduled observers in node #115, base/src/lu.rs.
//! The caller supplies the timer and the worker handoff at 0x15d6730.
use std::future::Future;
use std::pin::Pin;
use std::sync::Once;
use std::time::Duration;

pub type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

const OBSERVER: &str = "tokio_scheduled_observer";

async fn timer_wait<W: Future<Output = ()>>(seconds: f64, timer: impl FnOnce(Duration) -> W) {
    timer(Duration::from_secs_f64(seconds)).await;
}

/// At 0x15d5cb0 either signed zero skips the timer. A nonzero duration
/// that rounds down to zero still enters the timer.
///
/// # Panics
/// Negative, nonfinite or out-of-range seconds fail conversion on poll.
pub async fn wait<W: Future<Output = ()>>(seconds: f64, timer: impl FnOnce(Duration) -> W) {
    if seconds == 0.0 {
        return;
    }
    timer_wait(seconds, timer).await;
    debug_assert!(seconds.is_finite() && seconds > 0.0);
}

/// Pass the same guard for all named launches, as at 0x64f03d8. The
/// observer pair bypasses the guard and uses the same handoff directly.
/// The flag is forwarded unchanged for the supplied task.
///
/// # Panics
/// An observer launch panic poisons the guard. Later launches then panic
/// before handing off their tasks.
#[inline(always)]
pub fn launch<W: Future<Output = ()> + Send + 'static>(
    init: &Once,
    name: &str,
    flag: bool,
    task: Task,
    timer: impl Fn(Duration) -> W + Copy + Send + 'static,
    handoff: impl Fn(&str, bool, Task) + Copy,
) {
    init.call_once(move || {
        for (kind, seconds) in [("fast", 1.0), ("slow", 30.0)] {
            handoff(
                &format!("{OBSERVER}_{kind}"),
                true,
                Box::pin(observer(seconds, timer)),
            );
        }
    });
    handoff(name, flag, task);
}

/// At 0x15d6ef0 a missing name bypasses observer initialization and
/// immediately releases the handle returned by the direct spawn.
#[inline(always)]
pub fn launch_optional<W: Future<Output = ()> + Send + 'static, Handle>(
    init: &Once,
    name: Option<&str>,
    task: Task,
    timer: impl Fn(Duration) -> W + Copy + Send + 'static,
    handoff: impl Fn(&str, bool, Task) + Copy,
    spawn: impl FnOnce(Task) -> Handle,
) {
    if let Some(name) = name {
        launch(init, name, true, task, timer, handoff);
    } else {
        drop(spawn(task));
    }
}

fn observer<W: Future<Output = ()>>(
    seconds: f64,
    timer: impl Fn(Duration) -> W + Copy,
) -> impl Future<Output = ()> {
    async move {
        loop {
            wait(seconds, timer).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{pending, ready};
    use std::panic::catch_unwind;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    fn poll(task: &mut Task) -> Poll<()> {
        task.as_mut().poll(&mut Context::from_waker(Waker::noop()))
    }

    #[test]
    fn unnamed_tasks_detach_without_initialization() {
        let init = Once::new();
        let handle = Arc::new(());
        let timer = |_| pending::<()>();
        let names = Mutex::new(Vec::new());
        let send = |name: &str, flag, _: Task| names.lock().unwrap().push((name.to_owned(), flag));
        launch_optional(&init, None, Box::pin(ready(())), timer, send, |_| {
            Arc::clone(&handle)
        });
        assert!(!init.is_completed());
        assert_eq!(Arc::strong_count(&handle), 1);
        assert!(names.lock().unwrap().is_empty());
        launch_optional(
            &init,
            Some(""),
            Box::pin(ready(())),
            timer,
            send,
            |_| panic!(),
        );
        assert!(init.is_completed());
        assert_eq!(names.lock().unwrap()[2], (String::new(), true));
    }

    #[test]
    fn first_handoff_installs_both_timers_in_order() {
        let tasks = Mutex::new(Vec::new());
        let send =
            |name: &str, flag, task| tasks.lock().unwrap().push((name.to_owned(), flag, task));
        // A function item in the node. Use one shared log for the test.
        static LOG: Mutex<Vec<Duration>> = Mutex::new(Vec::new());
        fn timer(duration: Duration) -> std::future::Pending<()> {
            LOG.lock().unwrap().push(duration);
            pending()
        }
        let init = Once::new();
        launch(&init, "a", false, Box::pin(ready(())), timer, send);
        launch(&init, "b", true, Box::pin(ready(())), timer, send);
        let mut tasks = tasks.into_inner().unwrap();
        assert_eq!(
            tasks
                .iter()
                .map(|(n, f, _)| (n.as_str(), *f))
                .collect::<Vec<_>>(),
            [
                ("tokio_scheduled_observer_fast", true),
                ("tokio_scheduled_observer_slow", true),
                ("a", false),
                ("b", true)
            ]
        );
        assert!(LOG.lock().unwrap().is_empty());
        for (_, _, task) in &mut tasks[..2] {
            assert!(poll(task).is_pending());
            assert!(poll(task).is_pending());
        }
        assert_eq!(
            *LOG.lock().unwrap(),
            [Duration::from_secs(1), Duration::from_secs(30)]
        );
        assert!(poll(&mut tasks[2].2).is_ready());
    }

    #[test]
    fn both_zeros_bypass_timer_but_positive_subnanosecond_waits() {
        for seconds in [0.0, -0.0, f64::from_bits(1)] {
            let mut task: Task = Box::pin(wait(seconds, |duration| {
                assert!(duration.is_zero());
                pending()
            }));
            assert_eq!(poll(&mut task).is_ready(), seconds == 0.0);
        }
        for seconds in [-0.1, f64::INFINITY, f64::NAN, u64::MAX as f64] {
            assert!(
                catch_unwind(|| {
                    let mut task: Task = Box::pin(wait(seconds, |_| ready(())));
                    poll(&mut task)
                })
                .is_err()
            );
        }
    }

    #[test]
    fn observer_rearms_only_after_completion() {
        static POLLS: Mutex<Vec<Duration>> = Mutex::new(Vec::new());
        let mut task: Task = Box::pin(observer(30.0, |duration| {
            let mut calls = POLLS.lock().unwrap();
            calls.push(duration);
            let first = calls.len() == 1;
            std::future::poll_fn(move |_| {
                if first {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
        }));
        assert!(poll(&mut task).is_pending());
        assert!(poll(&mut task).is_pending());
        assert_eq!(*POLLS.lock().unwrap(), [Duration::from_secs(30); 2]);
    }

    #[test]
    fn failed_initializer_drops_the_user_task_and_poisons_the_guard() {
        let init = Once::new();
        let timer = |_| pending();
        let token = Arc::new(());
        let attempts = Mutex::new(Vec::new());
        for _ in 0..2 {
            let retained = Arc::clone(&token);
            let result = catch_unwind(|| {
                launch(
                    &init,
                    "x",
                    true,
                    Box::pin(async move { drop(retained) }),
                    timer,
                    |name, _, _| {
                        attempts.lock().unwrap().push(name.to_owned());
                        panic!("observer handoff failed");
                    },
                );
            });
            assert!(result.is_err());
            assert_eq!(Arc::strong_count(&token), 1);
            assert_eq!(*attempts.lock().unwrap(), ["tokio_scheduled_observer_fast"]);
        }
    }
}
