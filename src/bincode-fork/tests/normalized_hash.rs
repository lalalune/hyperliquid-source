use bincode_fork::{
    Decode, DecoderImpl, SliceReader,
    abci::{GreetingHash, NormalizedGreetingHash as Hash, SignatureMap},
    decode_from_slice, encode_to_vec, standard,
};

fn map(v: &mut Vec<u8>, keys: &[(u8, u8)]) {
    v.push(keys.len().try_into().unwrap());
    for &(key, value) in keys {
        // Keys differ only at the last byte. The tail of the key matters.
        v.extend([7; 19]);
        v.push(key);
        v.extend([value; 8]);
        v.push(value ^ 0xff);
    }
}

fn greeting(left: &[(u8, u8)], right: &[(u8, u8)]) -> Vec<u8> {
    let mut v = vec![1];
    v.extend([0x55; 32]);
    map(&mut v, left);
    map(&mut v, right);
    v.extend([0x77; 32]);
    v
}

#[test]
fn separate_maps_last_row_wins() {
    let wire = greeting(&[(9, 3), (4, 5), (9, 2), (4, 6)], &[(4, 1), (4, 2), (4, 3)]);
    let expected = greeting(&[(4, 6), (9, 2)], &[(4, 3)]);
    let (raw, n) = decode_from_slice::<GreetingHash>(&wire, standard()).unwrap();
    assert_eq!(n, wire.len());
    assert_eq!(encode_to_vec(raw, standard()).unwrap(), wire);
    let (decoded, n) = decode_from_slice::<Hash>(&wire, standard()).unwrap();
    assert_eq!(n, wire.len());
    assert_eq!(encode_to_vec(&decoded, standard()).unwrap(), expected);
    assert_eq!(
        decode_from_slice::<Hash>(&expected, standard()).unwrap().0,
        decoded
    );
}

#[test]
fn storage_uses_distinct_keys() {
    for n in [0u8, 1, 2, 20, 21, 64, 65, 66] {
        let mut rows: Vec<_> = (0..n).rev().map(|k| (k, 42)).collect();
        if n > 0 {
            rows.extend([(0, 90), (0, 17)]);
        }
        let mut sorted: Vec<_> = (0..n).map(|k| (k, 42)).collect();
        if n > 0 {
            sorted[0].1 = 17;
        }
        let wire = greeting(&rows, &rows);
        let (hash, used) = decode_from_slice::<Hash>(&wire, standard()).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(
            encode_to_vec(&hash, standard()).unwrap(),
            greeting(&sorted, &sorted)
        );
        let Hash::Maps { left, right, .. } = hash else {
            panic!()
        };
        for side in [left, right] {
            match side {
                SignatureMap::Small(v) => {
                    assert!(n <= 64);
                    assert_eq!(v.len(), n as usize);
                }
                SignatureMap::Large(t) => {
                    assert!(n > 64);
                    assert_eq!(t.len(), n as usize);
                }
            }
        }
    }
}

#[test]
fn errors_retain_wire_meter_and_suffix() {
    let wire = greeting(&[(5, 1), (5, 2)], &[(8, 2)]);
    let check = |bytes: &[u8], limit: u64| {
        let mut a = DecoderImpl::new(SliceReader::new(bytes), standard().with_limit_bytes(limit));
        let mut b = DecoderImpl::new(SliceReader::new(bytes), standard().with_limit_bytes(limit));
        let raw = GreetingHash::decode(&mut a);
        let normalized = Hash::decode(&mut b);
        assert_eq!(raw.err(), normalized.err());
        assert_eq!(a.bytes_read(), b.bytes_read());
        assert_eq!(a.reader().remaining(), b.reader().remaining());
    };
    for n in 0..wire.len() {
        check(&wire[..n], u64::MAX);
    }
    for limit in 0..=400 {
        check(&wire, limit);
    }
    let mut bad = wire;
    bad[34 + 2 * 29 + 1 + 20] = 254;
    check(&bad, u64::MAX);
    assert!(decode_from_slice::<Hash>(&bad, standard()).is_err());
    check(&[3], u64::MAX);
}

#[test]
fn non_map_variants_are_unchanged() {
    let mut signatures = vec![0];
    signatures.extend([1; 32]);
    signatures.extend([1, 1, 2, 3, 4, 5, 6, 7, 8, 255, 0]);
    signatures.extend([2; 32]);
    let mut records = vec![2];
    for n in 0..3 {
        records.extend([n, n + 1]);
        records.extend([n + 3; 2048]);
    }
    for wire in [signatures, records] {
        let (value, n) = decode_from_slice::<Hash>(&wire, standard()).unwrap();
        assert_eq!(n, wire.len());
        assert_eq!(encode_to_vec(value, standard()).unwrap(), wire);
    }
}
