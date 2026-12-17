use node115_owned_frame_send::{Poll, TimedSender, chunk_deadlines};
use std::{borrow::Cow, cell::Cell, time::Duration};

#[test]
fn limits() {
    let max = i64::MAX as u64;
    for (sec, ns, delta, extra, expected, rem, reads) in [
        (7, 999_999_998, 2, 1, 9, 999_999_999, 1),
        (7, 999_999_999, 2, 1, 10, 0, 1),
        (max - 1, 999_999_999, 1, 0, max, 999_999_999, 1),
        (max - 1, 999_999_999, 1, 1, 946_080_013, 17, 2),
        (5, 0, max, 0, 946_080_013, 17, 2),
        (0, 0, max + 1, 0, 946_080_013, 17, 2),
        (1, 0, u64::MAX, 0, 946_080_013, 17, 2),
    ] {
        let count = Cell::new(0);
        let now = || {
            count.set(count.get() + 1);
            if count.get() == 1 {
                Duration::new(sec, ns)
            } else {
                Duration::new(13, 17)
            }
        };
        let mut arm = chunk_deadlines(Duration::new(delta, extra), now, |_, at| at);
        let at = arm(0);
        println!(
            "vector {sec} {ns} {delta} {extra} {} {} {}",
            at.as_secs(),
            at.subsec_nanos(),
            count.get()
        );
        assert_eq!((at, count.get()), (Duration::new(expected, rem), reads));
    }
}

#[test]
#[should_panic(expected = "overflow when adding duration to instant")]
fn second_overflow() {
    chunk_deadlines(
        Duration::MAX,
        || Duration::from_secs(i64::MAX as u64),
        |_, _| (),
    )(0);
}

#[test]
fn each_chunk_samples_again() {
    let mut clock = [Duration::from_secs(4), Duration::from_secs(12)].into_iter();
    let mut armed = vec![];
    let arm = chunk_deadlines(
        Duration::from_millis(250),
        || clock.next().unwrap(),
        |i, at| {
            armed.push((i, at));
            || panic!("ready write should skip polling")
        },
    );
    let mut sender = TimedSender::from_selected(Cow::Borrowed(&vec![0; 4_000_000]), arm).unwrap();
    assert_eq!(sender.poll(&mut std::io::sink()).unwrap(), Poll::Complete);
    drop(sender);
    assert_eq!(
        armed,
        [
            (0, Duration::from_millis(4250)),
            (1, Duration::from_millis(12250))
        ]
    );
}
