use node115_restart_delay::{restart_after_receive, timed_receive};
use node115_restart_threshold::{Counters, RestartStamp};
use std::{
    cell::RefCell,
    panic::{AssertUnwindSafe, catch_unwind},
    pin::Pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

type Log = RefCell<Vec<&'static str>>;
struct Record<'a>(&'a Log, &'static str);
impl Drop for Record<'_> {
    fn drop(&mut self) {
        self.0.borrow_mut().push(self.1);
    }
}

struct Child<'a> {
    log: &'a Log,
    payload: Record<'a>,
    polls: u8,
    scenario: &'static str,
}
impl<'a> Future for Child<'a> {
    type Output = Option<Record<'a>>;
    fn poll(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
        self.log.borrow_mut().push("poll");
        self.polls += 1;
        if self.polls < 3 {
            return Poll::Pending;
        }
        assert_ne!(self.scenario, "poll panic");
        Poll::Ready((self.scenario != "null").then(|| Record(self.log, "result")))
    }
}
impl Drop for Child<'_> {
    fn drop(&mut self) {
        self.payload.0.borrow_mut().push("child");
    }
}

#[test]
fn transfer_resume_and_unwind() {
    for scenario in ["first panic", "poll panic", "last panic", "null", "ready"] {
        let log = Log::default();
        let mut samples = 0;
        let clock = || {
            samples += 1;
            let first = samples == 1;
            log.borrow_mut().push(if first { "start" } else { "end" });
            assert_ne!(scenario, if first { "first panic" } else { "last panic" });
            RestartStamp {
                date: 16,
                second: if first { 0 } else { 600 },
                nanos: 0,
            }
        };
        let mut f = Box::pin(timed_receive(
            Record(&log, "payload"),
            clock,
            |payload| {
                log.borrow_mut().push("transfer");
                Child {
                    log: &log,
                    payload,
                    polls: 0,
                    scenario,
                }
            },
            2,
            true,
        ));
        let mut cx = Context::from_waker(Waker::noop());
        let mut expected = vec!["start"];
        if scenario != "first panic" {
            expected.push("transfer");
            for _ in 0..2 {
                assert!(f.as_mut().poll(&mut cx).is_pending());
                expected.push("poll");
                assert_eq!(*log.borrow(), expected);
            }
            expected.extend(["poll", "child"]);
        }
        expected.push("payload");
        if matches!(scenario, "ready" | "last panic" | "null") {
            if scenario != "null" {
                expected.push("result");
            }
            expected.push("end");
        }
        let outcome = catch_unwind(AssertUnwindSafe(|| f.as_mut().poll(&mut cx)));
        assert_eq!(*log.borrow(), expected);
        drop(f);
        assert_eq!(*log.borrow(), expected);
        assert_eq!(outcome.is_err(), scenario.ends_with("panic"));
        if let Ok(result) = outcome {
            let Poll::Ready(Some(input)) = result else {
                panic!()
            };
            assert_eq!(input.elapsed_for_comparison, 600.);
            let mut counts = Counters { at_b0: 2, at_b8: 1 };
            let mut wait = Box::pin(restart_after_receive(
                &mut counts,
                input,
                30.,
                || log.borrow_mut().push("release"),
                |duration| {
                    assert_eq!(duration, Duration::from_secs(7));
                    log.borrow_mut().push("timer");
                    std::future::ready(())
                },
            ));
            assert!(wait.as_mut().poll(&mut cx).is_ready());
            drop(wait);
            assert_eq!(counts, Counters { at_b0: 3, at_b8: 0 });
            expected.extend(["release", "timer"]);
            assert_eq!(*log.borrow(), expected);
        }
    }
}
