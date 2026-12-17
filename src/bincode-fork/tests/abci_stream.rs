use bincode_fork::{
    Decode, DecodeError as E, DecoderImpl, SliceReader, abci::AbciStreamGreeting as G,
    decode_from_slice, encode_to_vec, standard,
};

fn failure(v: &[u8], limit: u64, error: E, charged: u64, used: usize) {
    let mut d = DecoderImpl::new(SliceReader::new(v), standard().with_limit_bytes(limit));
    assert_eq!(G::decode(&mut d).unwrap_err(), error);
    assert_eq!(d.bytes_read(), charged);
    assert_eq!(d.reader().remaining(), &v[used..]);
}

#[test]
fn blob_charge_and_nested_failure() {
    let short = [0, 251, 251, 0, 1, 2];
    failure(&short, 262, E::LimitExceeded, 263, 4);
    failure(&short, 263, E::InvalidBytesLength, 263, 4);
    let mut overflow = vec![0, 253];
    overflow.extend([255; 8]);
    failure(&overflow, u64::MAX, E::LimitExceeded, 12, 10);
    failure(&[0, 0, 1, 2, 3, 4], 40, E::LimitExceeded, 2088, 6);
    assert!(matches!(
        decode_from_slice::<G>(&[0, 0, 0, 6], standard()),
        Err(E::UnexpectedVariant {
            type_name: "GreetingHash",
            found: 6,
            ..
        })
    ));
}

#[test]
fn summary_reads_one_word_at_a_time() {
    let v = [1, 250, 251, 251, 0, 252, 0, 0, 1, 0, 77];
    for (charge, used) in [(4, 0), (12, 1), (20, 2), (28, 5)] {
        failure(&v, charge - 1, E::LimitExceeded, charge, used);
    }
    let (value, n) = decode_from_slice::<G>(&v, standard().with_limit_bytes(28)).unwrap();
    assert_eq!(n, 10);
    assert_eq!(
        value,
        G::Kind1 {
            at_18: 250,
            at_8: 251,
            at_10: 65536
        }
    );
    assert_eq!(encode_to_vec(&value, standard()).unwrap(), v[..10]);
}

#[test]
fn widened_unit_and_invalid_tags() {
    for tag in 2..=5 {
        let (g, n) =
            decode_from_slice::<G>(&[252, tag, 0, 0, 0, 77], standard().with_limit_bytes(4))
                .unwrap();
        assert_eq!(n, 5);
        assert_eq!(encode_to_vec(g, standard()).unwrap(), [tag]);
    }
    assert!(matches!(
        decode_from_slice::<G>(&[251, 6, 0], standard()),
        Err(E::UnexpectedVariant {
            type_name: "AbciStreamGreeting",
            found: 6,
            ..
        })
    ));
}
