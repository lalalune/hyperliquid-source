use bincode_fork::{de::GossipRpcRequest as Q, enc::encode_to_vec_sized, *};

#[test]
fn canonical_request_widths() {
    let q = Q::ClientBlocks {
        first: 251,
        second: 1 << 32,
    };
    let bytes = [0, 251, 251, 0, 253, 0, 0, 0, 0, 1, 0, 0, 0];
    assert_eq!(encode_size(q, standard()), Ok(13));
    assert_eq!(encode_to_vec_sized(&q, standard()).unwrap(), bytes);
    assert_eq!(encode_to_vec_sized(&Q::Peers, standard()).unwrap(), [1]);
    assert_eq!(encode_to_vec_sized(&Q::Status, standard()).unwrap(), [2]);
    let (q, used) =
        decode_from_slice::<Q>(&[251, 0, 0, 251, 1, 0, 252, 2, 0, 0, 0, 99], standard()).unwrap();
    assert_eq!(used, 11);
    assert_eq!(encode_to_vec_sized(&q, standard()).unwrap(), [0, 1, 2]);
}

#[test]
fn marker_survives_payload_refusal() {
    let q = Q::ClientBlocks {
        first: 65536,
        second: u64::MAX,
    };
    let mut dst = [0xcc; 10];
    assert_eq!(
        encode_into_slice(q, &mut dst, standard()),
        Err(EncodeError::UnexpectedEnd)
    );
    assert_eq!(dst, [0, 252, 0, 0, 1, 0, 253, 0xcc, 0xcc, 0xcc]);
    let mut counter = SizeWriter::with_initial(u64::MAX - 3);
    let mut encoder = EncoderImpl::new(&mut counter, standard());
    assert_eq!(
        q.encode(&mut encoder),
        Err(EncodeError::Other("size overflow"))
    );
    assert_eq!(counter.bytes_written, u64::MAX - 1);
}
