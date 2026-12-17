use bincode_fork::{
    Decode, DecodeError, DecoderImpl, IntegerType, SliceReader, standard,
    wire_compat::bulk_record_decoder::{self as bulk, Record},
};

#[test]
fn malformed_fields_stop_before_copy() {
    for first in [
        &[][..],
        &[250],
        &[251, 7, 0],
        &[252, 7, 0, 0, 0],
        &[253, 7, 0, 0, 0, 0, 0, 0, 0],
    ] {
        let charge = if first.is_empty() { 8 } else { 16 };
        for (marker, found) in [(254, IntegerType::U128), (255, IntegerType::Reserved)] {
            for len in 1..=10 {
                let mut input = first.to_vec();
                input.push(marker);
                input.resize(first.len() + len, 42);
                let mut d = DecoderImpl::new(
                    SliceReader::new(&input),
                    standard().with_limit_bytes(charge),
                );
                let reference = bulk::decode_prefix(&input, Some(charge), 0);
                assert_eq!(
                    Record::decode(&mut d).unwrap_err(),
                    DecodeError::InvalidIntegerType {
                        expected: IntegerType::Usize,
                        found
                    }
                );
                assert_eq!(
                    reference.result.unwrap_err(),
                    bulk::Error::Invalid {
                        expected_raw: 5,
                        found_raw: found.as_raw()
                    }
                );
                assert_eq!(
                    d.reader().remaining(),
                    &input[first.len() + usize::from(len <= 8)..]
                );
                assert_eq!(d.reader().remaining(), reference.remaining);
                assert_eq!((d.bytes_read(), reference.charged), (charge, charge));
            }
        }
    }
}

#[test]
fn second_charge_precedes_marker_and_fields_keep_wire_order() {
    for (start, limit, end) in [(0, 15, 16), (u64::MAX - 8, u64::MAX, u64::MAX)] {
        let mut d = DecoderImpl::with_initial_bytes_read(
            SliceReader::new(&[1, 255]),
            standard().with_limit_bytes(limit),
            start,
        );
        assert_eq!(Record::decode(&mut d), Err(DecodeError::LimitExceeded));
        assert_eq!(d.reader().remaining(), &[255]);
        assert_eq!(d.bytes_read(), end);
    }
    let mut input = vec![253];
    input.extend(u64::MAX.to_le_bytes());
    input.extend([251, 0x34, 0x12]);
    input.extend((0..2048).map(|i| i as u8));
    input.push(88);
    let mut d = DecoderImpl::new(SliceReader::new(&input), standard().with_limit_bytes(2064));
    let record = Record::decode(&mut d).unwrap();
    assert_eq!(record.fields, [u64::MAX, 0x1234]);
    assert_eq!(
        record,
        bulk::decode_prefix(&input, Some(2064), 0).result.unwrap()
    );
    assert_eq!(d.reader().remaining(), &[88]);
    assert_eq!(d.bytes_read(), 2064);
}
