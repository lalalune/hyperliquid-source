use node115_client_block_success::{ReplayPayload, decode_replay_payload_prefix};
use node115_replay_wire_encoder::{encode_client_blocks, encode_replay_payload};

#[test]
fn encodes_tx_varint_boundaries_250_251_65536_and_roundtrips() {
    for len in [0usize, 1, 250, 251, 255, 256, 65535, 65536] {
        let payload = ReplayPayload::Tx(vec![0xa5; len]);
        let wire = encode_replay_payload(&payload).unwrap();
        assert_eq!(wire[0], 1, "Tx discriminant must be 1");
        if len <= 250 {
            assert_eq!(wire.len(), 2 + len);
        } else if len <= 65535 {
            assert_eq!(wire[1], 251);
            assert_eq!(wire.len(), 4 + len);
        } else {
            assert_eq!(wire[1], 252);
            assert_eq!(wire.len(), 6 + len);
        }
        let decoded = decode_replay_payload_prefix(&wire, 10_000_000);
        assert!(decoded.remaining.is_empty());
        assert_eq!(decoded.result.unwrap(), payload);
    }
}

#[test]
fn encode_client_blocks_empty_emits_exact_three_zero_prefix() {
    assert_eq!(encode_client_blocks(&[]).unwrap(), vec![0, 0, 0]);
}
