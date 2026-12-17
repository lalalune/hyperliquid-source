use bincode_fork::{
    enc::encode_to_vec_sized,
    forward::{Body, ForwardFrame},
    *,
};

fn prefix(signed: &[u8]) -> Vec<u8> {
    let mut v = vec![0x44; 20];
    v.extend([5, 1, 2, 3, 4, 5, 6, 7, 8, 255]);
    v.extend([0x55; 20]);
    v.extend([250, 251, 251, 0]);
    v.extend(signed);
    v.push(17);
    v
}

#[test]
fn boundaries_and_presence_order() {
    for (encoded, value) in [
        (&[0][..], 0),
        (&[1], -1),
        (&[250], 125),
        (&[251, 251, 0], -126),
        (&[253, 254, 255, 255, 255, 255, 255, 255, 255], i64::MAX),
        (&[253, 255, 255, 255, 255, 255, 255, 255, 255], i64::MIN),
    ] {
        let mut v = prefix(encoded);
        v.extend([1, 1, 1]); // snapshot, pair, map length
        v.extend([1; 20]);
        v.extend([252, 0, 0, 1, 0]);
        v.push(1);
        v.extend([2; 20]);
        v.extend([1, 1]);
        v.extend([3; 20]);
        v.push(1);
        v.extend([4; 20]);
        v.push(9);
        let (f, n) = decode_from_slice::<ForwardFrame>(&v, standard()).unwrap();
        assert_eq!(n, v.len());
        let Body::Status(_, status) = &f.body else {
            panic!()
        };
        assert_eq!(status.signed_80, value);
        let snap = status.snapshot.as_ref().unwrap();
        let (map, set) = snap.map_and_set.as_ref().unwrap();
        assert_eq!(map, &[([1; 20], 65536)]);
        assert_eq!(set, &[[2; 20]]);
        assert_eq!(snap.addresses.as_ref().unwrap(), &[[3; 20]]);
        assert_eq!(snap.values, [([4; 20], 9)]);
        assert_eq!(encode_to_vec_sized(&f, standard()).unwrap(), v);
        for i in 0..n {
            assert!(decode_from_slice::<ForwardFrame>(&v[..i], standard()).is_err());
            assert_eq!(
                encode_into_slice(&f, &mut vec![0; i], standard()),
                Err(EncodeError::UnexpectedEnd)
            );
        }
    }
}
#[test]
fn bad_presence_and_map_overflow_stop_at_field() {
    for tail in [&[2][..], &[1, 2], &[1, 0, 2]] {
        let mut v = prefix(&[1]);
        v.extend(tail);
        v.push(77);
        let mut d = DecoderImpl::new(SliceReader::new(&v), standard());
        assert!(matches!(
            ForwardFrame::decode(&mut d),
            Err(DecodeError::UnexpectedVariant { found: 2, .. })
        ));
        assert_eq!(d.reader().remaining(), [77]);
    }
    let mut v = prefix(&[1]);
    v.extend([1, 0, 0, 253]);
    v.extend([255; 8]);
    v.push(77);
    let mut d = DecoderImpl::new(SliceReader::new(&v), standard().with_limit_bytes(u64::MAX));
    assert_eq!(
        ForwardFrame::decode(&mut d),
        Err(DecodeError::LimitExceeded)
    );
    assert_eq!(d.reader().remaining(), [77]);
}
