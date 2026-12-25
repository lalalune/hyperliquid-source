use node115_claim_rewards::*;

fn record(n: u8) -> ClaimEvent {
    EventState {
        tag: 0,
        word_08: 0,
        word_28: 0,
        bytes_60: [0; 12],
        mode_170a: 0,
    }
    .record(
        [n; 20],
        (0, n as u64),
        &[Metadata {
            decimals: 0,
            width: 0,
        }],
        &LabelContext {
            before_tokens: [0; 3],
            tokens: vec![],
            after_tokens: [0; 3],
            book: (),
        },
        |_, _, _, _| unreachable!(),
        |_, _| Ok::<_, ()>(None),
    )
    .unwrap()
}

#[test]
fn append_and_grow_in_order() {
    let mut sink = EventSink {
        recorder_word: 0,
        mode_word: 0,
        block_number: 0,
        block_time: [0; 12],
        delay: false,
        queue: vec![],
    };
    for n in 0..9 {
        assert!(matches!(
            sink.send(record(n), || [0; 12], |_| unreachable!()),
            Delivery::Buffered
        ));
        let expected = match n {
            0..=3 => 4,
            4..=7 => 8,
            _ => 16,
        };
        assert_eq!(sink.queue.capacity(), expected);
        assert_eq!(sink.mode_word, expected as u64);
    }
    for (n, event) in sink.queue.iter().enumerate() {
        assert_eq!(event.recipients, [[n as u8; 20]]);
        assert_eq!(event.quantity, n as f64);
    }
}

#[test]
fn grouped_second_sample_and_maximum_fallback() {
    let stamp = |d: u32, s: u32, ns: u32| {
        let mut bytes = [0; 12];
        bytes[..4].copy_from_slice(&d.to_le_bytes());
        bytes[4..8].copy_from_slice(&s.to_le_bytes());
        bytes[8..].copy_from_slice(&ns.to_le_bytes());
        bytes
    };
    let mut sink = EventSink {
        recorder_word: 0,
        mode_word: (1 << 63) + 2,
        block_number: 42,
        block_time: stamp(20, 0, 0),
        delay: true,
        queue: vec![],
    };
    for (delay, sample, expected) in [
        (true, stamp(20, 86399, 900_000_000), stamp(36, 0, 0)),
        (
            true,
            stamp(20, 86399, 1_899_999_999),
            stamp(20, 86399, 1_999_999_999),
        ),
        (
            true,
            stamp(366 * 16 + 4, 86399, 1_900_000_000),
            stamp(8192 + 16 + 14, 0, 0),
        ),
        (
            true,
            stamp(0x7fffd6de, 86399, 900_000_000),
            stamp(0x7fffd6de, 86399, 999_999_999),
        ),
        (false, stamp(20, 59, 0), stamp(20, 59, 0)),
    ] {
        sink.delay = delay;
        let mut samples = [[0; 12], sample].into_iter();
        let Delivery::Group {
            now,
            block,
            time,
            event,
        } = sink.send_timed(record(3), || samples.next().unwrap())
        else {
            panic!()
        };
        assert_eq!(samples.next(), None);
        assert_eq!((now, block, time), (expected, 42, sink.block_time));
        assert_eq!(event.recipients, [[3; 20]]);
    }
}
