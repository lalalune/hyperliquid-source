use node115_owned_frame_send::{ParkFailure, Poll, SignalSlot, TimedSender, WriteDriver, park_io};
use std::{borrow::Cow, cell::Cell, sync::atomic::Ordering::SeqCst, task::Waker, time::Duration};

fn signal() -> [u8; 12] {
    let mut r = [0; 12];
    r[4] = 1;
    r
}

#[test]
fn drain_errno_table() {
    let batch = [signal(); 2];
    for errno in 0..=123 {
        let pending = SignalSlot::default();
        pending.pending.store(true, SeqCst);
        pending.subscribed.store(true, SeqCst);
        let mut reads = 0;
        let mut flag = false;
        let mut calls = 0;
        let outcome = park_io(
            None,
            &mut flag,
            |ms| {
                assert_eq!(ms, -1);
                Ok(&batch)
            },
            |_| unreachable!(),
            |buf, flags| {
                assert_eq!(flags, 0);
                assert_eq!(buf.len(), 128);
                reads += 1;
                match reads {
                    1 => Ok(128),
                    2 => Ok(1),
                    3 if errno == 0 => Ok(0),
                    3 => Err(errno),
                    _ => unreachable!(),
                }
            },
            std::slice::from_ref(&pending),
            |_| calls += 1,
        );
        let code = match outcome {
            Ok(()) => 0,
            Err(ParkFailure::Closed) => -1,
            Err(ParkFailure::Receive(e)) => e,
            _ => unreachable!(),
        };
        println!(
            "drain {errno} {code} {reads} {calls} {} {} {}",
            u8::from(flag),
            u8::from(pending.pending.load(SeqCst)),
            pending.version.load(SeqCst)
        );
    }
}

#[test]
fn writer_precedes_signal_delivery() {
    let driver = WriteDriver::default();
    let mut sender =
        TimedSender::from_selected(Cow::Borrowed(b"x"), |_| || std::task::Poll::Pending).unwrap();
    let budget = Cell::new(Some(2));
    let mut drive = || {
        driver
            .drive(
                &mut sender,
                &mut |data| Ok(data.len()),
                &budget,
                &|| unreachable!(),
                Waker::noop(),
            )
            .unwrap()
    };
    assert_eq!(drive(), Poll::Pending);
    let mut writer = signal();
    writer[0] = 4;
    writer[4] = 2;
    let batch = [signal(), writer, signal()];
    let slots: [SignalSlot; 4] = std::array::from_fn(|i| {
        let slot = SignalSlot::default();
        slot.pending.store(i != 1, SeqCst);
        slot.subscribed.store(i != 2, SeqCst);
        slot
    });
    slots[0].version.store(u64::MAX, SeqCst);
    let mut seen = vec![];
    let mut flag = false;
    park_io(
        Some(Duration::from_nanos(1)),
        &mut flag,
        |ms| {
            assert_eq!(ms, 1);
            Ok(&batch)
        },
        |id| {
            assert_eq!(id, 2);
            &driver
        },
        |_, _| {
            assert_eq!(driver.shared.load(SeqCst), 65538);
            Err(11)
        },
        &slots,
        |i| {
            seen.push(i);
            if i == 0 {
                slots[0].pending.store(true, SeqCst);
            }
        },
    )
    .unwrap();
    assert_eq!(seen, [0, 3]);
    assert_eq!(
        slots.each_ref().map(|s| s.version.load(SeqCst)),
        [1, 0, 0, 2]
    );
    assert_eq!(
        slots.each_ref().map(|s| s.pending.load(SeqCst)),
        [true, false, false, false]
    );
    assert_eq!(drive(), Poll::Complete);
    assert!(!flag);
    park_io(
        None,
        &mut flag,
        |_| Err(4),
        |_| unreachable!(),
        |_, _| unreachable!(),
        &slots,
        |_| unreachable!(),
    )
    .unwrap();
    flag = true;
    assert_eq!(
        park_io(
            None,
            &mut flag,
            |_| Err(22),
            |_| unreachable!(),
            |_, _| unreachable!(),
            &slots,
            |_| unreachable!()
        ),
        Err(ParkFailure::Wait(22))
    );
    assert!(flag);
    park_io(
        None,
        &mut flag,
        |_| Err(4),
        |_| unreachable!(),
        |_, _| Err(11),
        &slots,
        |i| seen.push(i),
    )
    .unwrap();
    assert_eq!(seen, [0, 3, 0]);
    assert!(!flag);
}
