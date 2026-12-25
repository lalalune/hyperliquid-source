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
fn rolling_ledger() {
    let mut event = record(1);
    event.state_bytes[..4].copy_from_slice(&((2023u32 << 13) | 24).to_le_bytes());
    let mut now = [0; 12];
    let day = (2024u32 << 13) | (60 << 4);
    now[..4].copy_from_slice(&day.to_le_bytes());
    now[4..8].copy_from_slice(&35999u32.to_le_bytes());
    for (mode, path) in [(0, "logs//20240229"), (1, "logs//hourly/20240229/9")] {
        let mut w = ImmediateWriter {
            slot: Some(WriterSlot {
                backend: String::new(),
                period: 0,
                flags: [mode, 0],
            }),
            last: [0; 12],
            post_enabled: true,
        };
        for pass in 0..2 {
            assert!(w.write_rolling(
                "logs/",
                now,
                &event,
                |name| {
                    assert_eq!(pass, 0);
                    assert_eq!(name, path);
                    name.to_string()
                },
                |slot, time, line| {
                    assert_eq!(slot.as_ref().unwrap().backend, path);
                    assert_eq!(time, now);
                    assert!(line.starts_with(b"{\"time\":\"2023-01-01T00:00:00\""));
                    assert!(line.ends_with(b"}}}}\n"));
                },
                || true,
                |b| assert_eq!(b, path)
            ));
            assert_eq!(w.last, now);
        }
    }
}

#[test]
fn preparation_precedes_replacement() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let mut writer = ImmediateWriter {
        slot: Some(WriterSlot {
            backend: LedgerBackend {
                name: "previous".into(),
                buffer: Some(17),
                interval: 4.0,
                last_flush: Some([3; 12]),
            },
            period: 0,
            flags: [1, 0],
        }),
        last: [7; 12],
        post_enabled: true,
    };
    let mut sample = [0; 12];
    sample[..4].copy_from_slice(&((2024u32 << 13) | 960).to_le_bytes());
    let mut event = record(1);
    event.state_bytes = sample;
    for failed in [true, false] {
        let mut steps = vec![];
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            writer.write_rolling(
                "α/",
                sample,
                &event,
                |name| {
                    LedgerBackend::prepare(
                        name.into(),
                        |path| {
                            steps.push(path.to_owned());
                            if failed { Err(1) } else { Ok(()) }
                        },
                        || {
                            assert!(!failed);
                            60.0
                        },
                    )
                },
                |slot, _, _| {
                    let backend = &slot.as_ref().unwrap().backend;
                    assert_eq!(backend.name, "α//hourly/20240229/0");
                    assert_eq!(backend.buffer, None);
                    assert_eq!(backend.last_flush, None);
                    assert_eq!(backend.interval, 60.0);
                },
                || true,
                |b| b.buffer = Some(8),
            )
        }));
        assert_eq!(steps, ["α//hourly/20240229/0"]);
        let slot = writer.slot.as_ref().unwrap();
        if failed {
            assert!(outcome.is_err());
            assert_eq!(writer.last, [7; 12]);
            assert_eq!(slot.period, 0);
            assert_eq!(slot.backend.name, "previous");
            assert_eq!(slot.backend.buffer, Some(17));
            assert_eq!(slot.backend.last_flush, Some([3; 12]));
        } else {
            assert!(outcome.unwrap());
            assert_eq!(writer.last, sample);
            assert_eq!(slot.backend.buffer, Some(8));
        }
    }
}
