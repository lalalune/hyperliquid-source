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
fn state_calendar_in_writer() {
    let mut event = record(1);
    let mut writer = ImmediateWriter {
        slot: Some(WriterSlot {
            backend: (),
            period: 0,
            flags: [0; 2],
        }),
        last: [0; 12],
        post_enabled: false,
    };
    for (year, kind, date) in [
        (2024i32, 0, "2024-02-29"),
        (2023, 8, "2023-03-01"),
        (-1, 8, "-0001-03-01"),
        (10000, 0, "+10000-02-29"),
    ] {
        event.state_bytes[..4].copy_from_slice(&((year << 13) | (60 << 4) | kind).to_le_bytes());
        event.state_bytes[4..8].copy_from_slice(&86399u32.to_le_bytes());
        event.state_bytes[8..].copy_from_slice(&1000001000u32.to_le_bytes());
        let mut line = vec![];
        assert!(writer.write(
            [0; 12],
            &event,
            |_, _| None,
            ClaimEvent::encode_state_ledger,
            |_, _, bytes| line.extend_from_slice(bytes),
            || unreachable!(),
            |_| unreachable!()
        ));
        assert!(
            line.starts_with(format!(r#"{{"time":"{date}T23:59:60.000001","hash":"#).as_bytes())
        );
        assert_eq!(line.last(), Some(&10));
    }
    event.state_bytes[4..8].copy_from_slice(&360000u32.to_le_bytes());
    assert!(!writer.write(
        [7; 12],
        &event,
        |_, _| None,
        ClaimEvent::encode_state_ledger,
        |_, _, _| unreachable!(),
        || unreachable!(),
        |_| unreachable!()
    ));
    assert_eq!(writer.last, [7; 12]);
}

#[test]
#[should_panic(expected = "index out of bounds")]
fn date_table_boundary() {
    let _ = LedgerDate(733 << 3).to_string();
}
