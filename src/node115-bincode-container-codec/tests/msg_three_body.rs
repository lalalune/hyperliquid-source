use bincode_fork::*;

fn reader(slice: &[u8], limit: usize) -> DecoderImpl<SliceReader<'_>, Configuration> {
    DecoderImpl {
        reader: SliceReader { slice },
        config: Configuration { limit: Some(limit) },
        bytes_read: 0,
    }
}

#[test]
fn five_individual_words_then_fixed_bytes() {
    let mut wire = vec![0xa9; 20];
    wire.extend([251, 1, 0, 250, 252, 0, 0, 1, 0, 253]);
    wire.extend(u64::MAX.to_le_bytes());
    wire.push(0);
    wire.extend(224..=255);
    wire.push(254);
    let mut d = reader(&wire, 92);
    let body = decode_msg_three_body(&mut d).unwrap();
    assert_eq!(body.address, [0xa9; 20]);
    assert_eq!(body.words, [1, 250, 65536, u64::MAX, 0]);
    assert_eq!(body.bytes, core::array::from_fn(|i| 224 + i as u8));
    assert_eq!((d.bytes_read, d.reader.slice), (92, &wire[71..]));
}

#[test]
fn independent_claims_on_truncation_and_limit() {
    let wire = [0; 57];
    for cut in 0..57 {
        let (used, end, charge) = match cut {
            0..=19 => (0, 20, 20),
            20..=24 => (cut, cut + 1, 28 + 8 * (cut - 20)),
            _ => (25, 57, 92),
        };
        let mut d = reader(&wire[..cut], charge);
        assert!(matches!(decode_msg_three_body(&mut d),
            Err(DecodeError::UnexpectedEnd { additional }) if additional == end - cut));
        assert_eq!((d.bytes_read, d.reader.slice), (charge, &wire[used..cut]));
        let mut d = reader(&wire, charge - 1);
        assert!(matches!(
            decode_msg_three_body(&mut d),
            Err(DecodeError::LimitExceeded)
        ));
        assert_eq!((d.bytes_read, d.reader.slice), (charge, &wire[used..]));
    }
}

#[test]
fn short_widened_payload_keeps_partial_bytes() {
    for slot in 0..5 {
        let pos = 20 + slot;
        for (marker, width) in [(251, 2), (252, 4), (253, 8)] {
            for have in 0..width {
                let mut wire = vec![0; pos + 1 + have];
                wire[pos] = marker;
                let mut d = reader(&wire, 92);
                assert!(matches!(decode_msg_three_body(&mut d),
                    Err(DecodeError::UnexpectedEnd { additional }) if additional == width - have));
                assert_eq!(
                    (d.bytes_read, d.reader.slice),
                    (28 + slot * 8, &wire[pos + 1..])
                );
            }
        }
    }
}
