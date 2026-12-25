use node115_restart_delay::wait;
use std::{
    cell::RefCell,
    marker::PhantomPinned,
    panic::{AssertUnwindSafe, catch_unwind},
    pin::Pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

#[derive(Debug, PartialEq)]
enum Event {
    Start(Duration),
    Poll,
    Drop,
}
use Event::*;

struct Timer<'a> {
    events: &'a RefCell<Vec<Event>>,
    ready_after: usize,
    pinned: std::cell::Cell<*const Self>,
    _pin: PhantomPinned,
}

impl Future for Timer<'_> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        let this = self.as_ref().get_ref();
        let old = this.pinned.replace(this);
        assert!(old.is_null() || std::ptr::eq(old, this));
        let mut events = this.events.borrow_mut();
        events.push(Poll);
        if this.ready_after == usize::MAX {
            panic!("poll failed");
        }
        if events.len() == this.ready_after + 2 {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

impl std::ops::Drop for Timer<'_> {
    fn drop(&mut self) {
        assert!(std::ptr::eq(self.pinned.get(), self));
        self.events.borrow_mut().push(Drop);
    }
}

#[test]
fn retain_across_pending_then_drop_once() {
    let mut cx = Context::from_waker(Waker::noop());
    for pending in 0..=32 {
        for finish in [false, true] {
            let events = RefCell::new(Vec::new());
            let mut future = Box::pin(wait(3, 30., |duration| {
                events.borrow_mut().push(Start(duration));
                Timer {
                    events: &events,
                    ready_after: pending,
                    pinned: Default::default(),
                    _pin: PhantomPinned,
                }
            }));
            let mut want = vec![];
            for n in 0..pending + usize::from(finish) {
                let result = future.as_mut().poll(&mut cx);
                if n == 0 {
                    want.push(Start(Duration::from_secs(7)));
                }
                want.push(Poll);
                assert_eq!(result.is_ready(), n == pending);
                if n == pending {
                    want.push(Drop);
                }
                assert_eq!(*events.borrow(), want);
            }
            drop(future);
            if !finish && pending > 0 {
                want.push(Drop);
            }
            assert_eq!(events.into_inner(), want);
        }
    }
}

#[test]
fn zero_and_rounded_zero_take_different_paths() {
    for (counter, expected) in [(0, None), (1, Some(Duration::ZERO))] {
        let mut observed = None;
        let mut f = Box::pin(wait(counter, 1. + f64::EPSILON, |d| {
            observed = Some(d);
            std::future::ready(())
        }));
        assert!(
            f.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
        );
        drop(f);
        assert_eq!(observed, expected);
    }
}

#[test]
fn unwind_owns_only_a_constructed_timer() {
    for (counter, fail_start, expected) in [
        (64, false, vec![]),
        (1, true, vec![Start(Duration::from_secs(1))]),
        (1, false, vec![Start(Duration::from_secs(1)), Poll, Drop]),
    ] {
        let events = RefCell::new(vec![]);
        let mut f = Box::pin(wait(counter, f64::INFINITY, |d| {
            events.borrow_mut().push(Start(d));
            if fail_start {
                panic!("constructor failed");
            }
            Timer {
                events: &events,
                ready_after: usize::MAX,
                pinned: Default::default(),
                _pin: PhantomPinned,
            }
        }));
        assert!(
            catch_unwind(AssertUnwindSafe(|| f
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))))
            .is_err()
        );
        assert_eq!(*events.borrow(), expected);
        drop(f);
        assert_eq!(events.into_inner(), expected);
    }
}
