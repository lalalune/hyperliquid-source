use bincode_fork::{Decode, DecodeError, DecoderImpl, SliceReader, decode_from_slice, standard};

#[test]
fn char_decode_rejects_illegal_rfc3629_lead_bytes_immediately() {
    for b in [0xC0u8, 0xC1, 0xF5, 0xF6, 0xF7] {
        assert_eq!(
            decode_from_slice::<char>(&[b], standard()),
            Err(DecodeError::InvalidCharEncoding([b, 0, 0, 0]))
        );

        let input = [b, b'A'];
        let mut dec = DecoderImpl::new(SliceReader::new(&input), standard().with_limit_bytes(1));
        assert_eq!(
            char::decode(&mut dec),
            Err(DecodeError::InvalidCharEncoding([b, 0, 0, 0]))
        );
        assert_eq!(dec.reader().remaining(), &[b'A']);
        assert_eq!(dec.bytes_read(), 1);
    }

    for ch in ['A', 'é', '中', '🦀'] {
        let mut buf = [0u8; 4];
        let encoded = ch.encode_utf8(&mut buf).as_bytes();
        assert_eq!(
            decode_from_slice::<char>(encoded, standard()),
            Ok((ch, encoded.len()))
        );
    }
}
