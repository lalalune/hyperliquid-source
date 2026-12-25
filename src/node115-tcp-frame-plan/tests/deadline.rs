#[path = "../deadline.rs"]
mod deadline;

use deadline::{ClockSample, DeadlineOverflow, ReadTimer};
use node115_tcp_frame_plan::next_chunk;

#[test]
fn bypass_and_fresh_intervals() {
    assert_eq!(ReadTimer::Header(0).deadline(|| unreachable!()), Ok(None));
    let mut seconds = 10;
    let mut clock = || {
        seconds += 1;
        ClockSample {
            seconds,
            nanos: 999_999_999,
        }
    };
    assert_eq!(
        ReadTimer::Header(255)
            .deadline(&mut clock)
            .unwrap()
            .unwrap()
            .seconds,
        51
    );
    let mut completed = 0;
    let mut deadlines = Vec::new();
    while let Some((_, end)) = next_chunk(4_000_001, completed) {
        let deadline = ReadTimer::PayloadChunk
            .deadline(&mut clock)
            .unwrap()
            .unwrap();
        assert_eq!(deadline.nanos, 999_999_999);
        deadlines.push(deadline.seconds);
        completed = end;
    }
    assert_eq!(deadlines, [32, 33]);
}

#[test]
fn last_representable_deadline_and_fresh_fallback() {
    for (timer, delay) in [(ReadTimer::Header(1), 40), (ReadTimer::PayloadChunk, 20)] {
        let last = ClockSample {
            seconds: i64::MAX - delay,
            nanos: 7,
        };
        assert_eq!(
            timer.deadline(|| last),
            Ok(Some(ClockSample {
                seconds: i64::MAX,
                nanos: 7
            }))
        );
        let overflow = ClockSample {
            seconds: last.seconds + 1,
            ..last
        };
        assert_eq!(timer.deadline(|| overflow), Err(DeadlineOverflow));
        // A deliberately regressing synthetic clock isolates the second sample.
        let mut samples = [
            overflow,
            ClockSample {
                seconds: 42,
                nanos: 17,
            },
        ]
        .into_iter();
        assert_eq!(
            timer.deadline(|| samples.next().unwrap()),
            Ok(Some(ClockSample {
                seconds: 946_080_042,
                nanos: 17
            }))
        );
    }
}
