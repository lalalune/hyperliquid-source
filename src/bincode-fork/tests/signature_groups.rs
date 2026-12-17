use bincode_fork::wire_compat::u64_reader_state::Reader;
use bincode_fork::{
    Decode, DecodeError as E, DecoderImpl, IntegerType as I, SliceReader, standard,
};

fn check(
    input: &[u8],
    initial: u64,
    limit: Option<u64>,
    used: usize,
    charge: u64,
    expected: Result<([u64; 8], u8), E>,
) {
    let config = limit.map_or(standard(), |n| standard().with_limit_bytes(n));
    let mut d = DecoderImpl::with_initial_bytes_read(SliceReader::new(input), config, initial);
    let actual = bincode_fork::de::BlockSignature::decode(&mut d).map(|s| (s.limbs, s.recovery));
    assert_eq!(actual, expected);
    assert_eq!(d.bytes_read(), charge);
    assert_eq!(d.reader().remaining(), &input[used..]);
    // Independent limb reader stops before the raw recovery byte.
    let mut r = Reader::new(input, limit, initial);
    let limbs = r.read_four().and_then(|a| r.read_four().map(|b| (a, b)));
    if let Ok((a, b)) = limbs {
        assert_eq!(
            r.charged(),
            if limit.is_some() {
                initial + 64
            } else {
                initial
            }
        );
        assert_eq!(r.remaining(), &input[used - usize::from(actual.is_ok())..]);
        if let Ok((words, _)) = actual {
            assert_eq!(&words[..4], &a);
            assert_eq!(&words[4..], &b);
        }
    } else {
        assert!(actual.is_err());
        assert_eq!((r.charged(), r.remaining()), (charge, &input[used..]));
    }
}

#[test]
fn two_reservations_then_one_raw_byte() {
    let data = [0, 1, 2, 3, 4, 5, 6, 7, 255, 99];
    for limit in 0..=64 {
        let (used, charge) = match limit {
            0..=31 => (0, 32),
            32..=63 => (4, 64),
            _ => (8, 65),
        };
        check(&data, 0, Some(limit), used, charge, Err(E::LimitExceeded));
    }
    for (offset, used, charge) in [(31, 0, 0), (63, 4, 32), (64, 8, 64)] {
        check(
            &data,
            u64::MAX - offset,
            Some(u64::MAX),
            used,
            u64::MAX - offset + charge,
            Err(E::LimitExceeded),
        );
    }
    for end in 0..9 {
        check(
            &data[..end],
            0,
            Some(65),
            end,
            match end {
                0..=3 => 32,
                4..=7 => 64,
                _ => 65,
            },
            Err(E::UnexpectedEnd { additional: 1 }),
        );
    }
    check(
        &data,
        0,
        Some(65),
        9,
        65,
        Ok(([0, 1, 2, 3, 4, 5, 6, 7], 255)),
    );
    let mut wide = vec![];
    for word in 0..8u64 {
        wide.push(253);
        wide.extend(word.to_le_bytes());
    }
    wide.extend([254, 88]);
    check(&wide, 17, None, 73, 17, Ok(([0, 1, 2, 3, 4, 5, 6, 7], 254)));
}

#[test]
fn marker_state_at_every_limb() {
    for pos in 0..8 {
        let charge = if pos < 4 { 32 } else { 64 };
        for (marker, found) in [(254, I::U128), (255, I::Reserved)] {
            for (len, expected) in [(8, I::U64), (9, I::U32)] {
                let mut data = vec![0; pos + len];
                data[pos] = marker;
                check(
                    &data,
                    0,
                    Some(65),
                    pos + usize::from(len == 8),
                    charge,
                    Err(E::InvalidIntegerType { expected, found }),
                );
            }
        }
        for len in 1..=8 {
            let mut data = vec![0; pos + len];
            data[pos] = 253;
            check(
                &data,
                0,
                Some(65),
                pos + 1,
                charge,
                Err(E::UnexpectedEnd {
                    additional: 9 - len,
                }),
            );
        }
    }
}
