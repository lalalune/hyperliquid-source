use bincode_fork::*;

fn reader(slice: &[u8], limit: usize) -> DecoderImpl<SliceReader<'_>, Configuration> {
    DecoderImpl {
        reader: SliceReader { slice },
        config: Configuration { limit: Some(limit) },
        bytes_read: 0,
    }
}

#[test]
fn widened_words_and_unprefixed_qc() {
    let mut wire = vec![0xbd; 20];
    wire.extend([251, 0, 1, 252, 1, 0, 1, 0, 253]);
    wire.extend(u64::MAX.to_le_bytes());
    wire.extend([1, 2, 3, 4, 5]);
    wire.extend([0xfa; 32]);
    wire.extend([0, 98]);
    let mut d = reader(&wire, 124);
    let body = decode_msg_four_body(&mut d).unwrap();
    assert_eq!(body.address, [0xbd; 20]);
    assert_eq!(body.words, [256, 65537, u64::MAX]);
    assert_eq!(body.qc.words, [1, 2, 3, 4, 5]);
    assert_eq!(body.qc.bytes, [0xfa; 32]);
    assert!(matches!(body.qc.certificate, CertificateMap::Small(q) if q.is_empty()));
    assert_eq!((d.bytes_read, d.reader.slice), (124, &wire[75..]));
}

#[test]
fn separate_claims_and_short_reads() {
    let wire = [0; 61];
    for n in 0..61 {
        let mut d = reader(&wire[..n], 124);
        let (used, need, attempt) = match n {
            0..=19 => (0, 20 - n, 20),
            20..=27 => (n, 1, 28 + 8 * (n - 20)),
            28..=59 => (28, 60 - n, 116),
            _ => (60, 1, 124),
        };
        assert!(matches!(
            decode_msg_four_body(&mut d),
            Err(DecodeError::UnexpectedEnd { additional }) if additional == need
        ));
        assert_eq!((d.bytes_read, d.reader.slice), (attempt, &wire[used..n]));
        let mut d = reader(&wire, attempt - 1);
        assert!(matches!(
            decode_msg_four_body(&mut d),
            Err(DecodeError::LimitExceeded)
        ));
        assert_eq!((d.bytes_read, d.reader.slice), (attempt, &wire[used..]));
    }
}

#[test]
fn reserved_marker_at_each_word_or_row_count() {
    for (n, charge) in (20..28).map(|n| (n, 28 + 8 * (n - 20))).chain([(60, 124)]) {
        for remaining in [8, 9] {
            let mut wire = vec![0; n + remaining];
            wire[n] = 255;
            let mut d = reader(&wire, charge);
            let Err(DecodeError::InvalidIntegerType {
                expected,
                found: IntegerType::Reserved,
            }) = decode_msg_four_body(&mut d)
            else {
                panic!("word at {n}")
            };
            // The fast path peeks without consuming and supplies type code 2.
            let (kind, used) = if remaining == 9 {
                (IntegerType::U32, n)
            } else {
                (IntegerType::U64, n + 1)
            };
            assert_eq!(expected as u8, kind as u8);
            assert_eq!((d.bytes_read, d.reader.slice), (charge, &wire[used..]));
        }
    }
}
