//! #115 0x2e467ea -> 0x2dd2980 -> 0x232cd90, vector accounting and peer-set construction.
use bincode_fork::{Decode, DecodeError, DecoderImpl, IntegerType, SliceReader, standard};
use net_utils::{GossipRpcRequest, GossipRpcResponse, PeerEntry};

const ROW: [u8; 7] = [0, 192, 0, 2, 7, 1, 42];

fn decode(wire: &[u8], limit: u64) -> (Result<usize, DecodeError>, usize, u64) {
    let mut decoder = DecoderImpl::new(SliceReader::new(wire), standard().with_limit_bytes(limit));
    let rows = GossipRpcResponse::decode(&mut decoder).map(|response| match response {
        GossipRpcResponse::Peers(entries) => entries.len(),
        _ => panic!("expected Peers"),
    });
    let consumed = wire.len() - decoder.reader().remaining().len();
    (rows, consumed, decoder.bytes_read())
}

#[test]
fn complete_reply_at_selected_limit() {
    let limit = GossipRpcRequest::Peers.response_limit();
    assert_eq!(limit, 10_000);
    // The same key appears in every row. Each occurrence enters the reservation.
    let mut wire = vec![1, 251, 0xa1, 1];
    wire.extend(ROW.repeat(417));
    assert_eq!(
        decode(&wire, limit),
        (Err(DecodeError::LimitExceeded), 4, 10_020)
    );
    wire[2] = 0xa0;
    assert_eq!(decode(&wire, limit), (Ok(1), 4 + 416 * ROW.len(), 5_420));
}

#[test]
fn reserve_before_invalid_boolean_and_refund_one_row_at_a_time() {
    let wire = [1, 2, 0, 192, 0, 2, 7, 2];
    assert_eq!(decode(&wire, 59), (Err(DecodeError::LimitExceeded), 2, 60));
    // One row still reserved, plus the NodeIp tag and flag. The four octets are raw.
    assert_eq!(
        decode(&wire, 60),
        (Err(DecodeError::InvalidBooleanValue(2)), 8, 41)
    );
}

#[test]
fn multiplication_overflow_leaves_only_tag_and_count_charged() {
    let mut wire = vec![1, 253];
    wire.extend((u64::MAX / 24 + 1).to_le_bytes());
    assert_eq!(
        decode(&wire, 10_000),
        (Err(DecodeError::LimitExceeded), 10, 12)
    );
}

#[test]
fn reserved_marker_distinguishes_count_and_scalar() {
    // Nine remaining bytes select the fast path, which leaves the marker unread.
    for (mut wire, expected, charged) in [
        (vec![1], IntegerType::U32, 12),
        (vec![1, 1, 0, 192, 0, 2, 7, 1], IntegerType::Usize, 25),
    ] {
        let consumed = wire.len();
        wire.extend([255; 9]);
        let error = DecodeError::InvalidIntegerType {
            expected,
            found: IntegerType::Reserved,
        };
        assert_eq!(decode(&wire, 10_000), (Err(error), consumed, charged));
    }
}

#[test]
fn individual_row_reads_raw_octets_without_a_second_charge() {
    let mut decoder = DecoderImpl::new(SliceReader::new(&ROW), standard().with_limit_bytes(13));
    let peer = PeerEntry::decode(&mut decoder).unwrap();
    assert_eq!(peer.ip.octets(), [192, 0, 2, 7]);
    assert!(peer.is_validator);
    assert_eq!((peer.value, decoder.bytes_read()), (42, 13));

    let mut short = DecoderImpl::new(SliceReader::new(&ROW[..3]), standard().with_limit_bytes(4));
    assert_eq!(
        PeerEntry::decode(&mut short),
        Err(DecodeError::UnexpectedEnd { additional: 2 })
    );
    assert_eq!(short.reader().remaining(), &ROW[1..3]);
    assert_eq!(short.bytes_read(), 4);
}

#[test]
fn only_the_response_normalizes_and_the_last_whole_row_wins() {
    // A sorts before B by octets, but after B as a little-endian dword.
    let wire = [
        1, 5, 0, 192, 0, 2, 1, 0, 20, // B
        0, 10, 0, 0, 9, 0, 90, // A
        0, 10, 0, 0, 9, 1, 91, // A
        0, 192, 0, 2, 1, 1, 21, // B
        0, 10, 0, 0, 9, 0, 7,   // A
        255, // outside the response
    ];
    let (rows, used) =
        bincode_fork::decode_from_slice::<Vec<PeerEntry>>(&wire[1..], standard()).unwrap();
    assert_eq!(used, wire.len() - 2);
    assert_eq!(rows.len(), 5);
    assert_eq!(rows[0].value, 20);
    assert_eq!(rows[4].value, 7);
    let (reply, used) =
        bincode_fork::decode_from_slice::<GossipRpcResponse>(&wire, standard()).unwrap();
    assert_eq!(used, wire.len() - 1);
    assert_eq!(reply, GossipRpcResponse::Peers(vec![rows[4], rows[3]]));
}

#[test]
fn both_sort_and_storage_boundaries_preserve_the_last_duplicate() {
    for unique in [19u8, 20, 64, 65] {
        let mut wire = vec![1, unique + 1];
        for key in (1..=unique).rev() {
            wire.extend([0, 192, 0, 2, key, 1, key]);
        }
        wire.extend([0, 192, 0, 2, unique, 0, 0]);
        let (GossipRpcResponse::Peers(rows), _) =
            bincode_fork::decode_from_slice(&wire, standard()).unwrap()
        else {
            panic!("expected Peers");
        };
        assert_eq!(rows.len(), usize::from(unique));
        for (key, row) in (1..=unique).zip(rows) {
            assert_eq!(row.ip.octets(), [192, 0, 2, key]);
            let expected = if key == unique {
                (false, 0)
            } else {
                (true, u64::from(key))
            };
            assert_eq!((row.is_validator, row.value), expected);
        }
    }
}

#[test]
fn invalid_flag_in_either_occurrence_fails_before_replacement() {
    let mut wire = vec![1, 2];
    wire.extend(ROW.repeat(2));
    for (flag, charged) in [(7, 41), (14, 30)] {
        wire[flag] = 2;
        assert_eq!(
            decode(&wire, 60),
            (Err(DecodeError::InvalidBooleanValue(2)), flag + 1, charged)
        );
        wire[flag] = 1;
    }
}
