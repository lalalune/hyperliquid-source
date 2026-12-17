use node115_owned_frame_send::{Poll, TimedSender, WriteReadiness, lazy_timer};
use std::{
    borrow::Cow,
    cell::Cell,
    io,
    sync::atomic::{AtomicU64, Ordering::SeqCst},
    task::Poll as Task,
    time::Duration,
};

#[test]
fn send_routes() {
    for outcome in [-11, -4, -32, 0, 1, 6] {
        for generation in [0, 255] {
            for bits in [0, 1, 2, 0xc, 0x30, u64::MAX] {
                let shared = AtomicU64::new(0xffff_ffff_ffff_ffff);
                let budget = Cell::new(Some(1));
                let wakes = Cell::new(0);
                let mut calls = 0;
                let registered = Cell::new(0);
                let mut sender = TimedSender::from_selected(Cow::Borrowed(b"x"), |_| {
                    lazy_timer(Duration::ZERO, Duration::ZERO, |_| {
                        assert_eq!(budget.get(), None);
                        registered.set(registered.get() + 1);
                        || Task::Pending
                    })
                })
                .unwrap();
                let mut send = |data: &[u8]| {
                    calls += 1;
                    assert_eq!(data.len(), 6);
                    assert_eq!(budget.get(), Some(0));
                    if outcome < 0 {
                        Err(io::Error::from_raw_os_error(-outcome))
                    } else {
                        Ok(outcome as usize)
                    }
                };
                let route = match sender.poll_socket(
                    &mut send,
                    &shared,
                    &budget,
                    &|| wakes.set(wakes.get() + 1),
                    || WriteReadiness::Ready { bits, generation },
                ) {
                    Ok(Poll::Pending) => 1,
                    Ok(Poll::Complete) => 0,
                    Err(e) if e.kind() == io::ErrorKind::WriteZero => 2,
                    Err(e) => -e.raw_os_error().unwrap(),
                };
                assert_eq!(sender.charged(), 6);
                assert_eq!(calls, 1);
                assert_eq!(budget.get(), Some(0));
                println!(
                    "socket {outcome} {generation} {bits} {} {route} {} {}",
                    shared.load(SeqCst),
                    wakes.get(),
                    registered.get()
                );
            }
        }
    }
}

#[test]
fn readiness_retry_refund_and_resume() {
    let shared = AtomicU64::new(0x37003f);
    let budget = Cell::new(Some(2));
    let mut sender = TimedSender::from_selected(Cow::Borrowed(b"x"), |_| {
        || {
            assert_eq!(budget.get(), Some(0));
            Task::Pending
        }
    })
    .unwrap();
    let mut states = [
        WriteReadiness::Ready {
            bits: 1,
            generation: 55,
        },
        WriteReadiness::Pending,
    ]
    .into_iter();
    assert_eq!(
        sender
            .poll_socket(
                &mut |_| Err(io::Error::from_raw_os_error(11)),
                &shared,
                &budget,
                &|| unreachable!(),
                || states.next().unwrap()
            )
            .unwrap(),
        Poll::Pending
    );
    assert_eq!(shared.load(SeqCst), 0x37003e);
    assert_eq!(budget.get(), Some(1));
    assert_eq!(
        sender
            .poll_socket(
                &mut |buf| Ok(buf.len()),
                &shared,
                &budget,
                &|| unreachable!(),
                || WriteReadiness::Ready {
                    bits: 2,
                    generation: 55
                }
            )
            .unwrap(),
        Poll::Complete
    );
    assert_eq!(budget.get(), Some(0));
    assert_eq!(sender.charged(), 6);
}

#[test]
fn shutdown_refunds_and_preempts_expiry() {
    let budget = Cell::new(Some(255));
    let mut sender =
        TimedSender::from_selected(Cow::Borrowed(b"x"), |_| || unreachable!()).unwrap();
    let e = sender
        .poll_socket(
            &mut |_| unreachable!(),
            &AtomicU64::new(0),
            &budget,
            &|| unreachable!(),
            || WriteReadiness::Shutdown,
        )
        .unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::Other);
    assert_eq!(budget.get(), Some(255));
    assert!(sender.is_released());
}

#[test]
fn refresh_snapshot_at_next_chunk() {
    let budget = Cell::new(Some(1));
    let wakes = Cell::new(0);
    let mut sender =
        TimedSender::from_selected(Cow::Owned(vec![0; 4_000_000]), |_| || unreachable!()).unwrap();
    let result = sender
        .poll_socket(
            &mut |buf| Ok(buf.len()),
            &AtomicU64::new(0),
            &budget,
            &|| wakes.set(wakes.get() + 1),
            || WriteReadiness::Ready {
                bits: 1,
                generation: 0,
            },
        )
        .unwrap();
    assert_eq!(result, Poll::Pending);
    assert_eq!(wakes.get(), 2);
    assert_eq!(sender.charged(), 4_000_005);
}

#[test]
fn linux_errno_classes() {
    for errno in 1..=123 {
        let budget = Cell::new(None);
        let mut sender =
            TimedSender::from_selected(Cow::Borrowed(b"x"), |_| || Task::Pending).unwrap();
        let mut polls = 0;
        let result = sender.poll_socket(
            &mut |_| Err(io::Error::from_raw_os_error(errno)),
            &AtomicU64::new(0),
            &budget,
            &|| unreachable!(),
            || {
                polls += 1;
                if polls == 1 {
                    WriteReadiness::Ready {
                        bits: 0,
                        generation: 0,
                    }
                } else {
                    WriteReadiness::Pending
                }
            },
        );
        if errno == 11 {
            assert_eq!(result.unwrap(), Poll::Pending)
        } else {
            assert_eq!(result.unwrap_err().raw_os_error(), Some(errno))
        }
        println!("errno_case {errno} {polls}");
    }
}
