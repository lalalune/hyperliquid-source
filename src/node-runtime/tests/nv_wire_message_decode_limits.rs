use bincode_fork::{Decode, DecodeError, DecoderImpl, SliceReader, standard};
use node_runtime::{gossip_rpc::wire::ReplayPayload, peer_sync::NvWireMessage};

#[test]
fn nv_wire_message_decode_respects_configured_decoder_limit() {
    // Case 1: Limit::Bytes larger than hardcoded MESSAGE_LIMIT (10_000_000) and Limit::NoLimit
    // must allow decoding an empty Tx frame [1, 0] even when bytes_read is already 10_000_000.
    let empty_tx = [1u8, 0u8];
    let mut big_limit = DecoderImpl::with_initial_bytes_read(
        SliceReader::new(&empty_tx),
        standard().with_limit_bytes(20_000_000),
        10_000_000,
    );
    let decoded = NvWireMessage::decode(&mut big_limit).expect("20MB limit allows empty Tx");
    assert_eq!(decoded.0, ReplayPayload::Tx(vec![]));

    let mut no_limit =
        DecoderImpl::with_initial_bytes_read(SliceReader::new(&empty_tx), standard(), 10_000_000);
    let decoded = NvWireMessage::decode(&mut no_limit).expect("NoLimit allows empty Tx");
    assert_eq!(decoded.0, ReplayPayload::Tx(vec![]));

    // Case 2: Smaller Limit::Bytes(64) must fail at the length prefix without consuming or
    // copying the 1024-byte payload.
    let mut payload = vec![1u8, 251, 0, 4]; // Tx(len = 1024 as u16 LE varint)
    payload.extend(std::iter::repeat_n(0xaa, 1024));
    let mut small_limit = DecoderImpl::new(
        SliceReader::new(&payload),
        standard().with_limit_bytes(64),
    );
    let err = NvWireMessage::decode(&mut small_limit)
        .err()
        .expect("oversized Tx must fail with LimitExceeded");
    assert!(matches!(err, DecodeError::LimitExceeded));
    assert_eq!(
        small_limit.reader().remaining().len(),
        1024,
        "decoder must stop before consuming the oversized payload"
    );
}
