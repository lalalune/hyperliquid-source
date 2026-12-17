use bincode_fork::*;

fn decoder(bytes: &[u8], limit: usize) -> DecoderImpl<SliceReader<'_>, Configuration> {
    DecoderImpl {
        reader: SliceReader { slice: bytes },
        config: Configuration { limit: Some(limit) },
        bytes_read: 0,
    }
}

#[test]
fn every_cut_and_limit_for_two_words() {
    let mut wire: Vec<u8> = (0..86).collect();
    wire[20] = 2;
    // #115 charges 20, then 8 for a one-byte count, then 2 << 5.
    // Tuple entries are (charged, consumed, missing); None denotes tag 2.
    for end in 0..=wire.len() {
        for limit in 0..=93 {
            let mut d = decoder(&wire[..end], limit);
            let result = decode_prefix_2cdc130(&mut d);
            let (charged, consumed, missing) = match (limit, end) {
                (0..=19, _) => (20, 0, None),
                (_, 0..=19) => (20, 0, Some(20 - end)),
                (20..=27, _) => (28, 20, None),
                (_, 20) => (28, 20, Some(1)),
                (28..=91, _) => (92, 21, None),
                (_, 21..=52) => (92, 21, Some(53 - end)),
                (_, 53..=84) => (92, 53, Some(85 - end)),
                _ => (92, 85, Some(0)),
            };
            assert_eq!(d.bytes_read, charged);
            assert_eq!(d.reader.slice, &wire[consumed..end]);
            match (result, missing) {
                (Ok(prefix), Some(0)) => {
                    assert_eq!(prefix.first, wire[..20]);
                    assert_eq!(prefix.words.len(), 2);
                    assert_eq!(prefix.words[0], wire[21..53]);
                    assert_eq!(prefix.words[1], wire[53..85]);
                }
                (Err(DecodeError::UnexpectedEnd { additional }), Some(n)) if n > 0 => {
                    assert_eq!(additional, n);
                }
                (Err(DecodeError::LimitExceeded), None) => {}
                other => panic!("end={end} limit={limit} {other:?}"),
            }
        }
    }
}

#[test]
fn first_charge_overflow_leaves_input_and_counter_intact() {
    let mut d = decoder(&[7; 20], usize::MAX);
    d.bytes_read = usize::MAX - 19;
    assert!(matches!(
        decode_prefix_2cdc130(&mut d),
        Err(DecodeError::LimitExceeded)
    ));
    assert_eq!(d.bytes_read, usize::MAX - 19);
    assert_eq!(d.reader.slice.len(), 20);
}

#[test]
fn corrupt_count_changes_error_at_nine_remaining_bytes() {
    let mut wire = [0; 29];
    wire[20] = 254;
    for (end, expected, consumed) in [(28, IntegerType::U64, 21), (29, IntegerType::U32, 20)] {
        let mut d = decoder(&wire[..end], 28);
        match decode_prefix_2cdc130(&mut d) {
            Err(DecodeError::InvalidIntegerType {
                expected: actual,
                found: IntegerType::U128,
            }) => assert_eq!(actual as u8, expected as u8),
            other => panic!("{other:?}"),
        }
        assert_eq!(d.bytes_read, 28);
        assert_eq!(d.reader.slice, &wire[consumed..end]);
    }
}
