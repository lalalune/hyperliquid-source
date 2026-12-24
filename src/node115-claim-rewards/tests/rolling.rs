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
