use bincode_fork::{
    DecodeError, DecoderImpl, SliceReader,
    de::GossipResponse as Response,
    peers::{Peer, PeerSet},
    standard,
};

fn read(data: &[u8], limit: u64, used: usize, cost: u64) -> Result<Response, DecodeError> {
    let mut d = DecoderImpl::new(SliceReader::new(data), standard().with_limit_bytes(limit));
    let result = Response::decode_with_calendar(&mut d, |_| unreachable!());
    assert_eq!(d.reader().remaining(), &data[used..]);
    assert_eq!(d.bytes_read(), cost);
    result
}

#[test]
fn repeated_keys_keep_the_last_complete_row() {
    // RE-012 scout-28-plain, without the frame header and with a suffix.
    let data = [
        1, 3, 0, 1, 2, 3, 4, 0, 1, 0, 0, 0, 0, 1, 1, 2, 0, 1, 2, 3, 4, 1, 3, 99,
    ];
    let Ok(Response::Addresses(PeerSet::Small(rows))) = read(&data, 84, 23, 51) else {
        panic!()
    };
    assert_eq!(
        rows,
        [
            Peer {
                key: [0, 0, 0, 1],
                value: 2,
                flag: true
            },
            Peer {
                key: [1, 2, 3, 4],
                value: 3,
                flag: true
            }
        ]
    );
    assert_eq!(read(&data, 83, 2, 84), Err(DecodeError::LimitExceeded));
    assert_eq!(
        read(&data[..22], 84, 22, 51),
        Err(DecodeError::UnexpectedEnd { additional: 1 })
    );
}

#[test]
fn storage_depends_on_survivors() {
    for kept in [1u8, 20, 21, 64, 65] {
        let mut data = vec![1, 130];
        for i in 0..130 {
            data.extend([0, i % kept, 0, 0, 0, i % 2, i]);
        }
        let Ok(Response::Addresses(set)) = read(&data, 3132, data.len(), 1702) else {
            panic!()
        };
        match set {
            PeerSet::Small(rows) => {
                assert!(kept <= 64);
                assert_eq!(rows.len(), kept as usize);
                assert_eq!(rows[0].value, (129 / kept * kept) as u64);
            }
            PeerSet::Tree(map) => {
                assert_eq!(kept, 65);
                assert_eq!(map.len(), 65);
                assert_eq!(map[&[0; 4]], (65, true));
            }
        }
    }
}

#[test]
fn other_responses_pass_through() {
    assert_eq!(read(&[2, 0], 5, 2, 5), Ok(Response::Status(None)));
    assert_eq!(
        read(&[0, 0, 0], 16, 3, 16),
        Ok(Response::ClientBlocks(Ok(vec![])))
    );
}
