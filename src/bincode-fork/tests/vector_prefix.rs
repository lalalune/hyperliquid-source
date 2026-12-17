use bincode_fork::{ByteVec, Decode, DecodeError, DecoderImpl, IntegerType, SliceReader, standard};

// #115 calls 0x5821250 at both 0x5821b26 and 0x5824591.
// A 400-byte stand-in tests the latter's stride without assuming its schema.
fn check_prefix<T: Decode>() {
    for (marker, found) in [(254, IntegerType::U128), (255, IntegerType::Reserved)] {
        for n in 1..=10 {
            let wire = &[marker; 10][..n];
            let mut d = DecoderImpl::new(SliceReader::new(wire), standard().with_limit_bytes(8));
            let expected = if n <= 8 {
                IntegerType::U64
            } else {
                IntegerType::U32
            };
            assert_eq!(
                T::decode(&mut d).err(),
                Some(DecodeError::InvalidIntegerType { expected, found })
            );
            assert_eq!(d.bytes_read(), 8);
            assert_eq!(d.reader().remaining(), &wire[usize::from(n <= 8)..]);
        }
    }
}

#[test]
fn blob_length() {
    check_prefix::<ByteVec>();
}

#[test]
fn record_count() {
    check_prefix::<Vec<[u8; 400]>>();
}

#[test]
fn nonminimal_count_and_limit_precedence() {
    let wire = [251, 1, 0, 42];
    let mut d = DecoderImpl::new(SliceReader::new(&wire), standard().with_limit_bytes(407));
    assert_eq!(
        Vec::<[u8; 400]>::decode(&mut d).unwrap_err(),
        DecodeError::LimitExceeded
    );
    assert_eq!(d.bytes_read(), 408);
    assert_eq!(d.reader().remaining(), &[42]);
    let mut d = DecoderImpl::new(SliceReader::new(&[255]), standard().with_limit_bytes(7));
    assert_eq!(
        ByteVec::decode(&mut d).unwrap_err(),
        DecodeError::LimitExceeded
    );
    assert_eq!(d.bytes_read(), 8);
    assert_eq!(d.reader().remaining(), &[255]);
}
