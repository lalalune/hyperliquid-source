use node115_restart_delay::restart_after_receive;
use node115_restart_threshold::{Counters, ReadyInputs};
use std::{
    cell::RefCell,
    panic::{AssertUnwindSafe, catch_unwind},
    pin::Pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

struct Timer<'a> {
    events: &'a RefCell<Vec<&'static str>>,
    pending: bool,
    fail: bool,
}
impl Future for Timer<'_> {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        self.events.borrow_mut().push("poll");
        if self.pending {
            self.pending = false;
            return Poll::Pending;
        }
        assert!(!self.fail);
        Poll::Ready(())
    }
}
impl Drop for Timer<'_> {
    fn drop(&mut self) {
        self.events.borrow_mut().push("drop");
    }
}

#[test]
fn release_order_across_resume_and_unwind() {
    for (setting, b8, early) in [(0, 0, true), (2, 0, true), (3, 2, false)] {
        for allocated in [false, true] {
            for fail in [false, true] {
                let events = RefCell::new(vec![]);
                let mut c = Counters { at_b0: 2, at_b8: 1 };
                let input = ReadyInputs {
                    elapsed_for_comparison: 600.,
                    setting,
                    message_allocated: allocated,
                };
                let mut f = Box::pin(restart_after_receive(
                    &mut c,
                    input,
                    30.,
                    || events.borrow_mut().push("release"),
                    |d| {
                        assert_eq!(d, Duration::from_secs(7));
                        events.borrow_mut().push("start");
                        Timer {
                            events: &events,
                            pending: true,
                            fail,
                        }
                    },
                ));
                let mut cx = Context::from_waker(Waker::noop());
                assert!(f.as_mut().poll(&mut cx).is_pending());
                let mut expected = vec![];
                if early && allocated {
                    expected.push("release");
                }
                expected.extend(["start", "poll"]);
                assert_eq!(*events.borrow(), expected);
                let result = catch_unwind(AssertUnwindSafe(|| f.as_mut().poll(&mut cx)));
                if fail {
                    assert!(result.is_err());
                } else {
                    assert_eq!(result.unwrap(), Poll::Ready(()));
                }
                expected.extend(["poll", "drop"]);
                if !early && allocated {
                    expected.push("release");
                }
                assert_eq!(*events.borrow(), expected);
                drop(f);
                assert_eq!(events.into_inner(), expected);
                assert_eq!(
                    c,
                    Counters {
                        at_b0: 3,
                        at_b8: b8
                    }
                );
            }
        }
    }
}

#[test]
fn reset_skips_timer_and_saturation_uses_cap() {
    for (elapsed, b0, seconds) in [(600.0_f64.next_up(), 0, None), (600., u64::MAX, Some(29))] {
        let mut c = Counters {
            at_b0: u64::MAX,
            at_b8: u64::MAX,
        };
        let mut seen = None;
        let mut releases = 0;
        let input = ReadyInputs {
            elapsed_for_comparison: elapsed,
            setting: u64::MAX,
            message_allocated: true,
        };
        let mut f = Box::pin(restart_after_receive(
            &mut c,
            input,
            30.,
            || releases += 1,
            |d| {
                seen = Some(d);
                std::future::ready(())
            },
        ));
        assert!(
            f.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
        );
        drop(f);
        assert_eq!(seen, seconds.map(Duration::from_secs));
        assert_eq!(releases, 1);
        assert_eq!(
            c,
            Counters {
                at_b0: b0,
                at_b8: 0
            }
        );
    }
}
