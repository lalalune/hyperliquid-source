use bincode_fork::{
    Decode, DecodeError, DecoderImpl, SliceReader, standard,
    wire_compat::attachment_reader::{Attachment, Reader},
};

fn check(
    input: &[u8],
    limit: Option<u64>,
    initial: u64,
    consumed: usize,
    charge: u64,
    error: Option<DecodeError>,
) {
    let mut reference = Reader::new(input, limit, initial);
    let expected = reference.read_attachments();
    let config = limit.map_or(standard(), |n| standard().with_limit_bytes(n));
    let mut d = DecoderImpl::with_initial_bytes_read(SliceReader::new(input), config, initial);
    let result = Vec::<Attachment>::decode(&mut d);
    assert_eq!(d.bytes_read(), charge);
    assert_eq!(reference.charged(), charge);
    assert_eq!(d.reader().remaining(), &input[consumed..]);
    assert_eq!(reference.remaining(), &input[consumed..]);
    if let Some(error) = error {
        assert!(expected.is_err());
        assert_eq!(result.unwrap_err(), error);
    } else {
        assert_eq!(result.unwrap(), expected.unwrap());
    }
}

#[test]
fn forty_byte_reservation_and_refund() {
    let mut input = vec![2];
    input.extend([42; 32]);
    input.extend([1, 9]);
    input.extend([33; 32]);
    input.extend([3, 5, 6, 7, 99]);
    check(&input, Some(92), 0, 71, 92, None);
    check(&input, None, 17, 71, 17, None);
    check(&input, Some(87), 0, 1, 88, Some(DecodeError::LimitExceeded));
    check(
        &input,
        Some(88),
        0,
        34,
        89,
        Some(DecodeError::LimitExceeded),
    );
    check(
        &input[..68],
        Some(91),
        0,
        68,
        92,
        Some(DecodeError::LimitExceeded),
    );
    check(
        &input[..70],
        Some(92),
        0,
        68,
        92,
        Some(DecodeError::InvalidBytesLength),
    );
    for n in 0..32 {
        check(
            &input[..1 + n],
            Some(88),
            0,
            1,
            80,
            Some(DecodeError::UnexpectedEnd { additional: 32 - n }),
        );
        check(
            &input[..35 + n],
            Some(92),
            0,
            35,
            81,
            Some(DecodeError::UnexpectedEnd { additional: 32 - n }),
        );
    }
}

#[test]
fn checked_row_arithmetic() {
    let max = u64::MAX;
    for (count, charge) in [(max / 40 + 1, 8), (max / 40, max - 7)] {
        let mut wire = vec![253];
        wire.extend(count.to_le_bytes());
        check(
            &wire,
            Some(100),
            0,
            9,
            charge,
            Some(DecodeError::LimitExceeded),
        );
    }
    check(
        &[1],
        Some(max),
        max - 47,
        1,
        max - 39,
        Some(DecodeError::LimitExceeded),
    );
    check(&[0, 99], Some(8), 0, 1, 8, None);
}
