use chrono::{NaiveDateTime, TimeDelta};
use node_runtime::channel::{ScheduledChannel, forward_scheduled};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    future::{Future, pending, poll_fn, ready},
    rc::Rc,
    sync::Once,
    task::{Context, Poll, Waker},
    time::Duration,
};

fn now() -> NaiveDateTime {
    "2026-12-31T23:59:59.999999999".parse().unwrap()
}

#[test]
fn the_head_holds_its_place_across_repolls() {
    let mut input = VecDeque::from([
        (now() + TimeDelta::nanoseconds(1), 1),
        (now() - TimeDelta::seconds(4), 2),
        (now(), 3),
        (now() + TimeDelta::milliseconds(1118), 4),
    ]);
    let received = Cell::new(0);
    let sampled = Cell::new(0);
    let output = RefCell::new(vec![]);
    let delays = RefCell::new(vec![]);
    let mut fut = std::pin::pin!(forward_scheduled(
        async || {
            received.set(received.get() + 1);
            input.pop_front()
        },
        |i| {
            output.borrow_mut().push(i);
            true
        },
        || {
            sampled.set(sampled.get() + 1);
            now()
        },
        |d| {
            delays.borrow_mut().push(d);
            let mut polls = 0;
            poll_fn(move |_| {
                polls += 1;
                if polls <= 2 {
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
        }
    ));
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..2 {
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        assert_eq!((received.get(), sampled.get()), (1, 1));
        assert!(output.borrow().is_empty());
    }
    for _ in 0..2 {
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        assert_eq!((received.get(), sampled.get()), (4, 4));
        assert_eq!(*output.borrow(), [1, 2, 3]);
    }
    assert!(fut.as_mut().poll(&mut cx).is_ready());
    assert_eq!((received.get(), sampled.get()), (5, 4));
    assert_eq!(*output.borrow(), [1, 2, 3, 4]);
    assert_eq!(
        *delays.borrow(),
        [Duration::from_nanos(1), Duration::from_millis(1118)]
    );
}

#[test]
fn pending_input_samples_no_clock_and_closed_output_stops_receiving() {
    let attempts = Cell::new(0);
    let clocks = Cell::new(0);
    let token = Rc::new(());
    let mut fut = std::pin::pin!(forward_scheduled(
        async || {
            poll_fn(|_| {
                attempts.set(attempts.get() + 1);
                match attempts.get() {
                    1 => Poll::Pending,
                    2 => Poll::Ready(Some((now(), token.clone()))),
                    _ => panic!("receive after rejected send"),
                }
            })
            .await
        },
        |v| {
            assert!(Rc::ptr_eq(&token, &v));
            false
        },
        || {
            clocks.set(clocks.get() + 1);
            now()
        },
        |_| -> std::future::Ready<()> { panic!("zero delay entered timer") }
    ));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(fut.as_mut().poll(&mut cx).is_pending());
    assert_eq!(clocks.get(), 0);
    assert!(fut.as_mut().poll(&mut cx).is_ready());
    assert_eq!(clocks.get(), 1);
    assert_eq!(Rc::strong_count(&token), 1);
}

#[test]
fn cancelling_a_timer_drops_the_retained_item() {
    let token = Rc::new(());
    {
        let mut fut = std::pin::pin!(forward_scheduled(
            async || Some((now() + TimeDelta::seconds(1), token.clone())),
            |_| panic!("pending item was sent"),
            now,
            |_| pending()
        ));
        assert!(
            fut.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(Rc::strong_count(&token), 2);
    }
    assert_eq!(Rc::strong_count(&token), 1);
}

#[test]
fn direct_launch_bypasses_observers_and_the_external_label_is_suffixed_again() {
    let init = Once::new();
    let seen = RefCell::new(vec![]);
    let named = |name: &str, flag: bool, _| {
        assert!(flag);
        seen.borrow_mut().push(name.to_owned());
    };
    let immediate = |_| ready(());
    ScheduledChannel::NodeStreamConnection.launch(&init, ready(()), immediate, named, |_| {
        seen.borrow_mut().push("direct".into());
    });
    assert!(!init.is_completed());
    for label in [
        ScheduledChannel::ClientBlockOrTx,
        ScheduledChannel::ExternalTx,
    ] {
        label.launch(&init, ready(()), immediate, named, |_| {
            panic!("missing task name")
        });
    }
    assert_eq!(
        *seen.borrow(),
        [
            "direct",
            "tokio_scheduled_observer_fast",
            "tokio_scheduled_observer_slow",
            "client block or tx_forwarder",
            "external_tx_forwarder_forwarder",
        ]
    );
}

#[test]
fn midnight_after_a_leap_second_does_not_turn_a_negative_delta_into_a_wait() {
    let sample: NaiveDateTime = "2016-12-31T23:59:60.5".parse().unwrap();
    let due: NaiveDateTime = "2017-01-01T00:00:00".parse().unwrap();
    assert!(due > sample);
    assert_eq!(
        due.signed_duration_since(sample),
        TimeDelta::milliseconds(-500)
    );
    let sent = Cell::new(false);
    let mut fut = std::pin::pin!(forward_scheduled(
        async || Some((due, ())),
        |()| {
            sent.set(true);
            false
        },
        || sample,
        |_| -> std::future::Ready<()> { panic!("negative interval reached the timer") }
    ));
    assert!(
        fut.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
    );
    assert!(sent.get());
}
