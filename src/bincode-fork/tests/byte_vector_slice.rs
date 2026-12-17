use bincode_fork::{Decode, DecodeError, DecoderImpl, SliceReader, standard};

#[test]
fn short_blob_preserves_entire_payload() {
    for len in [1, 2, 250, 251, 65536, u64::MAX] {
        let mut wire = vec![253];
        wire.extend(len.to_le_bytes());
        for n in 0..len.min(4) {
            wire.truncate(9);
            wire.resize(9 + n as usize, 42);
            let mut d = DecoderImpl::new(SliceReader::new(&wire), standard());
            assert_eq!(
                Vec::<u8>::decode(&mut d),
                Err(DecodeError::InvalidBytesLength)
            );
            assert_eq!(d.reader().remaining(), &wire[9..]);
            assert_eq!(d.bytes_read(), 0);
        }
    }
}

#[test]
fn charge_precedes_slice_check() {
    for (initial, limit, charged, error) in [
        (0, 10, 11, DecodeError::LimitExceeded),
        (0, 11, 11, DecodeError::InvalidBytesLength),
        (
            u64::MAX - 9,
            u64::MAX,
            u64::MAX - 1,
            DecodeError::LimitExceeded,
        ),
    ] {
        let mut d = DecoderImpl::with_initial_bytes_read(
            SliceReader::new(&[3, 7, 9]),
            standard().with_limit_bytes(limit),
            initial,
        );
        assert_eq!(Vec::<u8>::decode(&mut d), Err(error));
        assert_eq!(d.bytes_read(), charged);
        assert_eq!(d.reader().remaining(), &[7, 9]);
    }
}

#[test]
fn copy_only_declared_bytes_and_keep_nonbyte_validation() {
    for n in 0..=3 {
        let wire = [n, 255, 0, 251];
        let mut d = DecoderImpl::new(SliceReader::new(&wire), standard().with_limit_bytes(11));
        let end = 1 + n as usize;
        assert_eq!(Vec::<u8>::decode(&mut d).unwrap(), &wire[1..end]);
        assert_eq!(d.reader().remaining(), &wire[end..]);
        assert_eq!(d.bytes_read(), 8 + u64::from(n));
    }
    let mut d = DecoderImpl::new(SliceReader::new(&[2, 3]), standard());
    assert_eq!(
        Vec::<bool>::decode(&mut d),
        Err(DecodeError::InvalidBooleanValue(3))
    );
}
