use node115_owned_tcp_receive::{Outcome, Receiver};
use node115_tcp_frame_plan::Header;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::task::Poll::{Pending, Ready};

fn frame(payload_len: u32) -> Receiver {
    Receiver::new(
        Header {
            payload_len,
            flag: 1,
        },
        u64::MAX,
    )
    .unwrap()
}

#[test]
fn charge_before_first_read_then_retry_without_recharging() {
    let count = AtomicU64::new(u64::MAX - 2);
    let mut r = frame(4);
    for _ in 0..2 {
        assert_eq!(
            r.poll_chunk::<()>(
                &count,
                |n| {
                    assert_eq!((n, count.load(Relaxed)), (4, 1));
                    Pending
                },
                || Pending
            ),
            Outcome::Pending
        );
    }
    let mut requests = vec![];
    assert_eq!(
        r.poll_chunk::<()>(
            &count,
            |n| {
                requests.push(n);
                if n == 4 { Ready(Ok(b"ab")) } else { Pending }
            },
            || Pending
        ),
        Outcome::Pending
    );
    assert_eq!(requests, [4, 2]);
    assert_eq!(r.chunk_filled(), 2);
    assert_eq!(
        r.poll_chunk::<()>(
            &count,
            |n| {
                assert_eq!(n, 2);
                Ready(Ok(b"cd"))
            },
            || panic!("ready read wins")
        ),
        Outcome::Complete {
            payload: b"abcd".to_vec(),
            decompress_after_read: true
        }
    );
    assert_eq!(count.load(Relaxed), 1);
}

#[test]
fn failed_attempts_keep_full_charge() {
    let count = AtomicU64::new(0);
    for (i, expected) in [
        Outcome::Eof,
        Outcome::Error(7),
        Outcome::Timeout,
        Outcome::InvalidHostInput,
    ]
    .into_iter()
    .enumerate()
    {
        let mut r = frame(3);
        let result = r.poll_chunk(
            &count,
            |n| {
                if n == 3 {
                    return Ready(Ok(b"x"));
                }
                assert_eq!(n, 2);
                match i {
                    0 => Ready(Ok(b"")),
                    1 => Ready(Err(7)),
                    2 => Pending,
                    _ => Ready(Ok(b"abc")),
                }
            },
            || {
                assert_eq!(i, 2);
                Ready(())
            },
        );
        assert_eq!(result, expected);
        assert_eq!(
            r.poll_chunk::<()>(&count, |_| unreachable!(), || unreachable!()),
            Outcome::Finished
        );
        assert_eq!(count.load(Relaxed), 3 * (i as u64 + 1));
    }
}

#[test]
fn empty_and_short_tail_are_separate_boundaries() {
    let count = AtomicU64::new(0);
    assert_eq!(
        frame(0).poll_chunk::<()>(&count, |_| unreachable!(), || unreachable!()),
        Outcome::Complete {
            payload: vec![],
            decompress_after_read: true
        }
    );
    let mut r = frame(4_000_001);
    let first = vec![42; 4_000_000];
    assert_eq!(
        r.poll_chunk::<()>(
            &count,
            |n| {
                assert_eq!(n, first.len());
                Ready(Ok(&first))
            },
            || unreachable!()
        ),
        Outcome::Progress
    );
    assert_eq!(count.load(Relaxed), 4_000_000);
    assert_eq!(
        r.poll_chunk::<()>(
            &count,
            |n| {
                assert_eq!(n, 1);
                Pending
            },
            || Ready(())
        ),
        Outcome::Timeout
    );
    assert_eq!(count.load(Relaxed), 4_000_001);
}
