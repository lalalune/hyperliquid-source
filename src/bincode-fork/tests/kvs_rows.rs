use bincode_fork::{
    Decode, DecodeError as E, DecoderImpl, IntegerType, SliceReader, enc::encode_to_vec_sized,
    standard,
};

type Rows = Vec<(Box<[u8]>, Box<[u8]>)>;

fn check(input: &[u8], limit: u64, error: E, charged: u64, used: usize) {
    let mut d = DecoderImpl::new(SliceReader::new(input), standard().with_limit_bytes(limit));
    assert_eq!(Rows::decode(&mut d).unwrap_err(), error);
    assert_eq!(d.bytes_read(), charged);
    assert_eq!(d.reader().remaining(), &input[used..]);
}

#[test]
fn reserve_before_keys_then_refund_per_row() {
    let wire = [2, 1, 7, 0, 1, 7, 2, 9, 8, 99];
    check(&wire, 71, E::LimitExceeded, 72, 1);
    let mut d = DecoderImpl::new(SliceReader::new(&wire), standard().with_limit_bytes(72));
    let rows = Rows::decode(&mut d).unwrap();
    assert_eq!(d.bytes_read(), 44);
    assert_eq!(d.reader().remaining(), &[99]);
    assert_eq!(
        rows,
        vec![
            (Box::<[u8]>::from([7]), Box::<[u8]>::from([])),
            (Box::<[u8]>::from([7]), Box::<[u8]>::from([9, 8]))
        ]
    );
    assert_eq!(encode_to_vec_sized(&rows, standard()).unwrap(), wire[..9]);
}

#[test]
fn checked_product_and_second_slice_precedence() {
    let mut wire = vec![253];
    wire.extend((1u64 << 59).to_le_bytes());
    check(&wire, u64::MAX, E::LimitExceeded, 8, 9);
    let short = [2, 1, 8, 20, 7];
    check(&short, 76, E::LimitExceeded, 77, 4);
    check(&short, 77, E::InvalidBytesLength, 77, 4);
}

#[test]
fn same_marker_rules_for_count_key_and_value() {
    for prefix in [&[][..], &[1], &[1, 0]] {
        for n in 1..=10 {
            let mut wire = prefix.to_vec();
            wire.extend(vec![254; n]);
            let expected = if n < 9 {
                IntegerType::U64
            } else {
                IntegerType::U32
            };
            check(
                &wire,
                64,
                E::InvalidIntegerType {
                    expected,
                    found: IntegerType::U128,
                },
                8 * (1 + prefix.len() as u64),
                prefix.len() + usize::from(n < 9),
            );
        }
    }
}

#[test]
fn length_transitions_and_partial_buffers() {
    for (len, prefix) in [
        (0, &[0][..]),
        (250, &[250]),
        (251, &[251, 251, 0]),
        (65535, &[251, 255, 255]),
        (65536, &[252, 0, 0, 1, 0]),
    ] {
        let rows: Rows = vec![(vec![17; len].into(), vec![34; len].into())];
        let mut wire = vec![1];
        for byte in [17, 34] {
            wire.extend(prefix);
            wire.extend(vec![byte; len]);
        }
        assert_eq!(encode_to_vec_sized(&rows, standard()).unwrap(), wire);
        assert_eq!(
            bincode_fork::decode_from_slice::<Rows>(&wire, standard()).unwrap(),
            (rows, wire.len())
        );
        if len > 0 {
            wire.pop();
            check(
                &wire,
                u64::MAX,
                E::InvalidBytesLength,
                24 + 2 * len as u64,
                1 + len + 2 * prefix.len(),
            );
        }
    }
}
