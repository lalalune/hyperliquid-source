use bincode_fork::{
    Decode, DecodeError as E, DecoderImpl, IntegerType, SliceReader, abci::GreetingHash,
    decode_from_slice, encode_into_slice, encode_size, encode_to_vec, standard,
};

fn failure(input: &[u8], limit: u64, charge: u64, consumed: usize, error: E) {
    let mut d = DecoderImpl::new(SliceReader::new(input), standard().with_limit_bytes(limit));
    assert_eq!(GreetingHash::decode(&mut d).unwrap_err(), error);
    assert_eq!(d.bytes_read(), charge);
    assert_eq!(d.reader().remaining(), &input[consumed..]);
}

#[test]
fn limb_reservation_survives_failed_word() {
    for (tag, key) in [(0, 0), (1, 20)] {
        for right in [false, true] {
            let mut v = vec![tag];
            v.extend([9; 32]);
            if right {
                v.push(0)
            }
            v.push(1);
            v.resize(v.len() + key, 7);
            let base = 44 + key as u64 + 8 * u64::from(right);
            let reservation = base + if tag == 0 { 72 } else { 76 };
            for group in 0..2 {
                let charge = base + 32 * (group + 1);
                let mut bad = v.clone();
                bad.push(254);
                failure(
                    &bad,
                    charge.max(reservation),
                    charge,
                    v.len() + 1,
                    E::InvalidIntegerType {
                        expected: IntegerType::U64,
                        found: IntegerType::U128,
                    },
                );
                v.extend([1; 4]);
            }
            failure(
                &v,
                u64::MAX,
                base + 65,
                v.len(),
                E::UnexpectedEnd { additional: 1 },
            );
        }
    }
}

#[test]
fn fixed_records_and_tags() {
    failure(
        &[2, 255],
        12,
        12,
        2,
        E::InvalidIntegerType {
            expected: IntegerType::Usize,
            found: IntegerType::Reserved,
        },
    );
    failure(
        &[2, 1, 254],
        20,
        20,
        3,
        E::InvalidIntegerType {
            expected: IntegerType::Usize,
            found: IntegerType::U128,
        },
    );
    failure(&[2, 1, 2, 3], 2067, 2068, 3, E::LimitExceeded);
    failure(
        &[2, 1, 2, 3],
        2068,
        2068,
        3,
        E::UnexpectedEnd { additional: 2047 },
    );
    assert!(matches!(
        decode_from_slice::<GreetingHash>(&[251, 3, 0], standard()),
        Err(E::UnexpectedVariant {
            type_name: "GreetingHash",
            found: 3,
            ..
        })
    ));
    let mut wire = vec![2];
    for n in 0..3 {
        wire.extend([250, 251, 251, 0]);
        wire.extend([n; 2048]);
    }
    let (hash, used) =
        decode_from_slice::<GreetingHash>(&wire, standard().with_limit_bytes(6196)).unwrap();
    assert_eq!(used, wire.len());
    assert_eq!(encode_size(&hash, standard()).unwrap(), used as u64);
    assert_eq!(encode_to_vec(&hash, standard()).unwrap(), wire);
    let mut dst = vec![0x55; used - 1];
    assert!(encode_into_slice(&hash, &mut dst, standard()).is_err());
    assert_eq!(&dst[used - 2048..], &[0x55; 2047]);
}

#[test]
fn row_charge_before_first_key_or_limb() {
    for (tag, stride) in [(0, 72), (1, 96)] {
        let mut v = vec![tag];
        v.extend([0; 32]);
        v.push(2);
        failure(&v, 43 + 2 * stride, 44 + 2 * stride, 34, E::LimitExceeded);
        v.pop();
        v.push(253);
        v.extend([255; 8]);
        failure(&v, u64::MAX, 44, 42, E::LimitExceeded);
    }
}
