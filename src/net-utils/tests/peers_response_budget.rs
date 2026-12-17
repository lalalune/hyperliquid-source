//! #115 0x2e467ea -> 0x2dd2980 -> 0x232cd90, before peer-set normalization.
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
    assert_eq!(decode(&wire, limit), (Ok(416), 4 + 416 * ROW.len(), 5_420));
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
