use bincode_fork::{
    Decode, DecodeError, DecoderImpl, SliceReader, standard,
    wire_compat::bulk_record_decoder as bulk,
};

#[test]
fn fixed32_shortfall_and_budget() {
    let wire = std::array::from_fn::<_, 33, _>(|i| i as u8);
    for n in 0..=33 {
        let mut d = DecoderImpl::new(
            SliceReader::new(&wire[..n]),
            standard().with_limit_bytes(32),
        );
        let result = <[u8; 32]>::decode(&mut d);
        if n < 32 {
            assert_eq!(
                result.unwrap_err(),
                DecodeError::UnexpectedEnd { additional: 32 - n }
            );
            assert_eq!(d.reader().remaining(), &wire[..n]);
        } else {
            assert_eq!(result.unwrap(), &wire[..32]);
            assert_eq!(d.reader().remaining(), &wire[32..n]);
        }
        assert_eq!(d.bytes_read(), 32);
    }
    for (initial, limit, charge) in [(0, 31, 32), (u64::MAX - 31, u64::MAX, u64::MAX - 31)] {
        let mut d = DecoderImpl::with_initial_bytes_read(
            SliceReader::new(&wire[..1]),
            standard().with_limit_bytes(limit),
            initial,
        );
        assert_eq!(
            <[u8; 32]>::decode(&mut d).unwrap_err(),
            DecodeError::LimitExceeded
        );
        assert_eq!(d.bytes_read(), charge);
        assert_eq!(d.reader().remaining(), &wire[..1]);
    }
}

#[test]
fn bulk_record_every_payload_cut() {
    let mut wire = vec![251, 42, 0, 7];
    wire.extend((0..2049).map(|i| i as u8));
    for n in 0..=2049 {
        let input = &wire[..4 + n];
        let reference = bulk::decode_prefix(input, Some(2064), 0);
        let mut d = DecoderImpl::new(SliceReader::new(input), standard().with_limit_bytes(2064));
        let actual = <(usize, usize, [u8; 2048])>::decode(&mut d);
        if n < 2048 {
            let additional = 2048 - n;
            assert_eq!(
                reference.result.unwrap_err(),
                bulk::Error::UnexpectedEnd {
                    additional: additional as u64
                }
            );
            assert_eq!(
                actual.unwrap_err(),
                DecodeError::UnexpectedEnd { additional }
            );
        } else {
            assert_eq!(actual.unwrap(), (42, 7, reference.result.unwrap().bytes));
        }
        assert_eq!(d.bytes_read(), 2064);
        assert_eq!(d.bytes_read(), reference.charged);
        assert_eq!(d.reader().remaining(), reference.remaining);
    }
}

#[test]
fn non_octets_still_validate_each_element() {
    let mut d = DecoderImpl::new(SliceReader::new(&[0, 2, 1]), standard());
    assert_eq!(
        <[bool; 3]>::decode(&mut d),
        Err(DecodeError::InvalidBooleanValue(2))
    );
    assert_eq!(d.reader().remaining(), &[1]);
}
