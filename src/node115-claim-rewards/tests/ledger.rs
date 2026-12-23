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
fn ledger_lines() {
    let mut e = record(0);
    e.state_bytes = core::array::from_fn(|i| i as u8);
    let mut writer = ImmediateWriter {
        slot: Some(WriterSlot {
            backend: (),
            period: 0,
            flags: [0; 2],
        }),
        last: [0; 12],
        post_enabled: false,
    };
    for i in 0..=255u8 {
        e.recipients = vec![[i; 20]; (i % 3) as usize];
        e.context = core::array::from_fn(|j| i.wrapping_add(j as u8));
        e.label = format!("a{}λ/🚀", char::from(i));
        e.quantity = match i {
            0 => -0.0,
            1 => -1e-12,
            2 => u64::MAX as f64,
            3 => 0.00000000005,
            4 => 1.25,
            5 => 1.0 / 2048.0,
            6 => 3.0 / 2048.0,
            _ => f64::from(i) / 10f64.powi(i as i32 % 14),
        };
        assert!(writer.write(
            [255; 12],
            &e,
            |_, _| None,
            |event, out| event.encode_ledger(out, |date, time| {
                assert_eq!(date, [0, 1, 2, 3]);
                assert_eq!(time, [4, 5, 6, 7, 8, 9, 10, 11]);
                Ok::<_, ()>(("2026-01-02".into(), "03:04:05".into()))
            }),
            |_, _, bytes| {
                assert_eq!(bytes.last(), Some(&10));
                println!(
                    "line {i} {:016x} {}",
                    e.quantity.to_bits(),
                    std::str::from_utf8(&bytes[..bytes.len() - 1]).unwrap()
                );
            },
            || unreachable!(),
            |_| unreachable!()
        ));
    }
    assert!(!writer.write(
        [1; 12],
        &e,
        |_, _| None,
        |event, out| event.encode_ledger(out, |_, _| Err(())),
        |_, _, _| unreachable!(),
        || unreachable!(),
        |_| unreachable!()
    ));
    assert_eq!(writer.last, [1; 12]);
}
