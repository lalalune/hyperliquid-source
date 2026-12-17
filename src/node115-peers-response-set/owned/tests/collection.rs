use node115_peers_owned::{decode_collection, PeerCollection, PeerValue};
use node115_peers_response_set::{address_vector, decode_frame, Error, ResponseError, PEERS_LIMIT};

#[test]
fn kept_prefix_drives_storage_and_shrink() {
    for kept in [0u8, 1, 20, 21, 63, 64, 65, 66] {
        let n = if kept == 0 { 0 } else { kept + 2 };
        let mut payload = vec![1, n];
        if kept != 0 {
            for k in (0..kept).rev() {
                payload.extend([0, k, 0, 0, 0, 0, k]);
            }
            payload.extend([0, 0, 0, 0, 0, 0, 99, 0, 0, 0, 0, 0, 1, 100]);
        }
        payload.push(0xff);
        let (set, count, charge, rest) = decode_collection(&payload).unwrap();
        assert_eq!(
            (count, charge, rest),
            (n as usize, 12 + 13 * u64::from(n), 1)
        );
        let rows: Vec<_> = match set {
            PeerCollection::Small(ring) => {
                assert!(kept <= 64);
                assert_eq!(ring.capacity(), kept as usize);
                assert!(ring.as_slices().1.is_empty());
                ring.into_iter().collect()
            }
            PeerCollection::Tree(tree) => {
                assert!(kept > 64);
                tree.into_iter().collect()
            }
        };
        assert_eq!(rows.len(), kept as usize);
        for (k, (key, entry)) in rows.into_iter().enumerate() {
            assert_eq!(key, [k as u8, 0, 0, 0]);
            assert_eq!(
                entry,
                PeerValue {
                    flag: k == 0,
                    value: if k == 0 { 100 } else { k as u64 }
                }
            );
        }
    }
}

#[test]
fn corrupt_last_duplicate_aborts_collection() {
    let mut bytes = [1, 2, 0, 1, 2, 3, 4, 0, 8, 0, 1, 2, 3, 4, 1, 9];
    assert!(decode_collection(&bytes).is_ok());
    bytes[14] = 2;
    assert_eq!(
        decode_collection(&bytes),
        Err(Error::Response(ResponseError::Addresses(
            address_vector::Error::InvalidBool
        )))
    );
}

#[test]
fn owned_rows_match_indexed_decoder_on_frozen_successes() {
    let mut cases = 0;
    let mut trees = 0;
    for line in include_str!("../../tests/corpus.tsv")
        .lines()
        .filter(|s| !s.starts_with('#'))
    {
        let mut fields = line.split('\t');
        let id = fields.next().unwrap();
        let hex = fields.next().unwrap();
        let expected = fields.next().unwrap();
        if !expected.starts_with("ok;") {
            continue;
        }
        cases += 1;
        let frame: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let (decoded, _) = decode_frame(&frame).unwrap();
        let set = &decoded.set;
        let storage = if expected.contains("storage=tree") {
            trees += 1;
            "tree"
        } else {
            "small"
        };

        let limits = node115_tcp_stream_frame_lz4::Limits {
            frame_payload: PEERS_LIMIT,
            decoded_capacity: PEERS_LIMIT,
        };
        let input = node115_tcp_stream_frame_lz4::read_frame(&mut &frame[..], limits)
            .unwrap()
            .unwrap();
        let (owned, count, charge, tail) = decode_collection(&input.payload).unwrap();
        assert_eq!(
            (count, charge, tail),
            (
                decoded.wire_rows,
                decoded.charged,
                decoded.payload_remaining
            ),
            "{id}"
        );
        let entries: Vec<_> = match owned {
            PeerCollection::Small(q) => {
                assert_eq!(storage, "small", "{id}");
                assert_eq!(q.capacity(), q.len(), "{id}");
                q.into_iter().collect()
            }
            PeerCollection::Tree(t) => {
                assert_eq!(storage, "tree", "{id}");
                t.into_iter().collect()
            }
        };
        assert_eq!(entries.len(), set.len(), "{id}");
        for ((key, value), peer) in entries.into_iter().zip(set.peers()) {
            assert_eq!(
                (key, value.value, value.flag),
                (peer.key, peer.value, peer.flag),
                "{id}"
            );
        }
    }
    assert_eq!((cases, trees), (195, 41));
}
