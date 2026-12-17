use bincode_fork::{
    de::GossipResponse,
    enc::{GossipResponseRef::Addresses, encode_to_vec_sized},
    peers::{Peer, PeerSet},
    *,
};
#[test]
fn wrapped_deque_keeps_logical_order() {
    let a = Peer {
        key: [3, 2, 1, 0],
        flag: true,
        value: 251,
    };
    let b = Peer {
        key: [0, 1, 2, 3],
        flag: false,
        value: 250,
    };
    let mut rows = std::collections::VecDeque::from([b, a]);
    rows.pop_front();
    rows.push_back(b);
    assert_eq!(rows.as_slices().1.len(), 1);
    let peers = PeerSet::Small(rows);
    let wire = [1, 2, 0, 3, 2, 1, 0, 1, 251, 251, 0, 0, 0, 1, 2, 3, 0, 250];
    assert_eq!(
        encode_to_vec_sized(&Addresses(&peers), standard()).unwrap(),
        wire
    );
    let mut short = [99; 6];
    assert!(encode_into_slice(Addresses(&peers), &mut short, standard()).is_err());
    assert_eq!(short, [1, 2, 0, 99, 99, 99]);
}
#[test]
fn reencode_after_compaction() {
    let input = [
        1, 3, 0, 1, 2, 3, 4, 0, 1, 0, 0, 0, 0, 1, 1, 2, 0, 1, 2, 3, 4, 1, 3,
    ];
    let mut d = DecoderImpl::new(SliceReader::new(&input), standard().with_limit_bytes(84));
    let GossipResponse::Addresses(rows) =
        GossipResponse::decode_with_calendar(&mut d, |_| panic!()).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        encode_to_vec_sized(&Addresses(&rows), standard()).unwrap(),
        [1, 2, 0, 0, 0, 0, 1, 1, 2, 0, 1, 2, 3, 4, 1, 3]
    );
}
