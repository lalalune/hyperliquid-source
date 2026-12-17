use bincode_fork::{
    enc::encode_to_vec_sized,
    forward::{Body, ForwardFrame},
    *,
};

fn frames() -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    for tag in [0, 1, 2, 3, 4, 6] {
        let mut v = vec![0x31; 20];
        v.push(tag);
        if tag >= 2 {
            v.extend([1, 2, 3, 4, 5, 6, 7, 8, 255]);
        }
        match tag {
            0 => v.extend([5, 1, 3, 251, 252, 255]),
            1 => {
                v.extend([251, 251, 0]);
                v.extend([0; 38]);
                v.push(1);
                v.extend([33; 20]);
                v.extend([42, 1, 2, 3, 4, 5, 6, 7, 8, 254]);
            }
            2 => {
                v.extend([10; 20]);
                v.push(1);
                v.extend([11; 32]);
                v.extend([1, 252, 0, 202, 154, 59]);
                v.extend([0; 39]);
            }
            3 => {
                v.extend([12; 20]);
                v.extend([1, 2, 3, 4, 5]);
                v.extend([13; 32]);
            }
            4 => {
                v.extend([14; 20]);
                v.extend([1, 2, 3]);
                v.extend([0; 37]);
                v.push(1);
                v.extend([15; 20]);
                v.extend([0; 9]);
            }
            6 => {
                v.extend([16; 20]);
                v.extend([17; 20]);
                v.extend([252, 0, 0, 1, 0, 253]);
                v.extend([255; 8]);
            }
            _ => unreachable!(),
        }
        all.push(v);
    }
    all
}
#[test]
fn literal_bodies_and_every_cut() {
    for mut v in frames() {
        let n = v.len();
        v.push(0xee);
        let (f, used) = decode_from_slice::<ForwardFrame>(&v, standard()).unwrap();
        assert_eq!(used, n);
        assert_eq!(f.origin, [0x31; 20]);
        match (&f.body, v[20]) {
            (Body::Opaque(b), 0) => assert_eq!(b, &[1, 3, 251, 252, 255]),
            (Body::Timeout(t), 1) => assert_eq!(
                (t.field, t.votes[0].1, t.votes[0].2.recovery),
                (251, 42, 254)
            ),
            (Body::Header(sig, h), 2) => assert_eq!(
                (sig.recovery, h.second_of_day, h.hashes[0]),
                (255, 86399, [11; 32])
            ),
            (Body::Vote(_, a, w, h), 3) => {
                assert_eq!((*a, *w, *h), ([12; 20], [1, 2, 3, 4, 5], [13; 32]))
            }
            (Body::TimeoutVote(_, a, w, q), 4) => {
                assert_eq!((*a, *w, q.votes[0].0), ([14; 20], [1, 2, 3], [15; 20]))
            }
            (Body::Pair(_, a, b, x, y), 6) => {
                assert_eq!((*a, *b, *x, *y), ([16; 20], [17; 20], 65536, u64::MAX))
            }
            _ => panic!(),
        }
        assert_eq!(encode_to_vec_sized(&f, standard()).unwrap(), v[..n]);
        for cut in 0..n {
            assert!(decode_from_slice::<ForwardFrame>(&v[..cut], standard()).is_err());
            let mut dst = vec![0xaa; cut + 1];
            assert_eq!(
                encode_into_slice(&f, &mut dst[..cut], standard()),
                Err(EncodeError::UnexpectedEnd)
            );
            assert_eq!(dst[cut], 0xaa);
        }
    }
}
#[test]
fn stops_before_wrong_body() {
    let mut v = vec![0; 20];
    v.extend([255, 9]);
    let mut d = DecoderImpl::new(SliceReader::new(&v), standard());
    assert!(ForwardFrame::decode(&mut d).is_err());
    assert_eq!(d.reader().remaining(), [9]);
    v[20] = 0;
    for (limit, error) in [
        (37, DecodeError::LimitExceeded),
        (38, DecodeError::InvalidBytesLength),
    ] {
        let mut d = DecoderImpl::new(SliceReader::new(&v), standard().with_limit_bytes(limit));
        assert_eq!(ForwardFrame::decode(&mut d), Err(error));
        assert_eq!(d.bytes_read(), 38);
    }
}
