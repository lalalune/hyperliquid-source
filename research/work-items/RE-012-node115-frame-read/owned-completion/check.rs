use node115_lz4_decode::{DecodeError, decode};
use node115_owned_tcp_receive::{Event, Outcome, Receiver, Report};
use node115_tcp_frame_plan::Header;

fn receiver(n: usize, flag: u8, limit: u64) -> Receiver {
    Receiver::new(
        Header {
            payload_len: n as u32,
            flag,
        },
        limit,
    )
    .unwrap()
}

#[test]
fn progress_precedes_success_even_on_short_tail() {
    // A single extended literal spanning a full read and a partial final chunk.
    let n = 4_000_000usize;
    let mut wire = (n as u32).to_le_bytes().to_vec();
    wire.push(0xf0);
    wire.extend(std::iter::repeat_n(255, (n - 15) / 255));
    wire.push(((n - 15) % 255) as u8);
    wire.extend(std::iter::repeat_n(42, n));
    let total = wire.len() as u64;
    let mut r = receiver(wire.len(), 1, total);
    let mut events = Vec::new();
    for event in [
        Event::<()>::Bytes(&wire[..n]),
        Event::Pending,
        Event::Bytes(&wire[n..n + 1]),
    ] {
        let state = r.step_frame(event, decode, |e| events.push(e)).unwrap();
        assert!(matches!(state, Outcome::Progress | Outcome::Pending));
        assert_eq!(
            events,
            [Report::Progress {
                read: n as u64,
                total
            }]
        );
    }
    let out = r
        .step_frame(Event::<()>::Bytes(&wire[n + 1..]), decode, |e| {
            events.push(e)
        })
        .unwrap();
    assert_eq!(
        out,
        Outcome::Complete {
            payload: vec![42; n],
            decompress_after_read: false
        }
    );
    assert_eq!(
        events,
        [
            Report::Progress {
                read: n as u64,
                total
            },
            Report::Progress { read: total, total },
            Report::Decoded {
                decoded: n,
                wire: wire.len()
            }
        ]
    );
    assert_eq!(
        r.step_frame(Event::<()>::Pending, decode, |_| panic!()),
        Ok(Outcome::Finished)
    );
}

#[test]
fn original_limit_and_actual_length_are_distinct() {
    let wire = [9, 0, 0, 0, 0x10, 42];
    for limit in [6, 8, 9] {
        let mut r = receiver(wire.len(), 1, limit);
        let mut reports = Vec::new();
        let result = r.step_frame(Event::<()>::Bytes(&wire), decode, |e| reports.push(e));
        if limit < 9 {
            assert_eq!(result, Err(DecodeError::Limit));
            assert!(reports.is_empty());
        } else {
            assert_eq!(
                result,
                Ok(Outcome::Complete {
                    payload: vec![42],
                    decompress_after_read: false
                })
            );
            assert_eq!(
                reports,
                [Report::Decoded {
                    decoded: 1,
                    wire: 6
                }]
            );
        }
        assert!(!r.is_live());
    }
}

#[test]
fn plain_flags_and_truncated_blocks() {
    for flag in 0..=255 {
        let mut r = receiver(1, flag, 1);
        let out = r.step_frame(Event::<()>::Bytes(&[7]), decode, |_| panic!());
        if flag == 1 {
            assert_eq!(out, Err(DecodeError::Header));
        } else {
            assert_eq!(
                out,
                Ok(Outcome::Complete {
                    payload: vec![7],
                    decompress_after_read: false
                })
            );
        }
    }
}

#[test]
fn no_report_for_partial_or_failed_chunk() {
    for n in [3_999_999, 4_000_000] {
        let mut r = receiver(n, 1, 4_000_000);
        let mut reports = Vec::new();
        let wire = vec![255; n];
        assert_eq!(
            r.step_frame(Event::<()>::Bytes(&wire), decode, |e| reports.push(e)),
            Err(DecodeError::Limit)
        );
        assert_eq!(reports.len(), usize::from(n == 4_000_000));
    }
    let mut r = receiver(4_000_000, 1, 4_000_000);
    for event in [Event::<()>::Bytes(&[0]), Event::Pending, Event::Timeout] {
        assert!(r.step_frame(event, decode, |_| panic!()).is_ok());
    }
    assert!(!r.is_live());
}
