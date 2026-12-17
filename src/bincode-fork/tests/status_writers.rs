use bincode_fork::{
    de::GossipStatusWire,
    enc::{GossipResponseRef::Status, encode_to_vec_sized},
    *,
};

#[test]
fn separate_markers_and_no_array_length() {
    let mut body = GossipStatusWire {
        fields: [0, 250, 251, 65536],
        round: None,
    };
    assert_eq!(
        encode_to_vec_sized(&Status(None), standard()).unwrap(),
        [2, 0]
    );
    let mut wire = vec![2, 1, 0, 250, 251, 251, 0, 252, 0, 0, 1, 0, 0];
    assert_eq!(
        encode_to_vec_sized(&Status(Some(&body)), standard()).unwrap(),
        wire
    );
    body.round = Some(0);
    wire.pop();
    wire.extend([1, 0]);
    assert_eq!(
        encode_to_vec_sized(&Status(Some(&body)), standard()).unwrap(),
        wire
    );
}

#[test]
fn round_payload_refusal_preserves_both_markers() {
    let body = GossipStatusWire {
        fields: [u64::MAX; 4],
        round: Some(u64::MAX),
    };
    let response = Status(Some(&body));
    assert_eq!(encode_size(response, standard()), Ok(48));
    let mut dst = [0xcc; 47];
    assert_eq!(
        encode_into_slice(response, &mut dst, standard()),
        Err(EncodeError::UnexpectedEnd)
    );
    assert_eq!(&dst[38..], &[1, 253, 204, 204, 204, 204, 204, 204, 204]);
}
