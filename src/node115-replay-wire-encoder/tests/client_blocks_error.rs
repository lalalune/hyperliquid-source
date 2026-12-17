use node115_client_blocks_error::{Value, decode_prefix};
use node115_replay_wire_encoder::{ReplayEncodeError, encode_client_blocks_error};

#[test]
fn error_prefix_preserves_pair_order_and_stops_before_next_record() {
    for index in 0..=6 {
        let fields = matches!(index, 1 | 5 | 6).then_some([251, 1 << 32]);
        let mut wire = encode_client_blocks_error(index, fields).unwrap();
        assert_eq!(&wire[..3], &[0, 1, index as u8]);
        if fields.is_some() {
            assert_eq!(&wire[3..], &[251, 251, 0, 253, 0, 0, 0, 0, 1, 0, 0, 0]);
            for end in 3..wire.len() {
                assert!(decode_prefix(&wire[2..end], None, 0).result.is_err());
            }
        }
        wire.push(0xfe);
        let decoded = decode_prefix(&wire[2..], None, 0);
        assert_eq!(decoded.result, Ok(Value { index, fields }));
        assert_eq!(decoded.remaining, &[0xfe]);
    }
}

#[test]
fn rejects_unknown_tag_or_wrong_pair_presence() {
    for index in [0, 1, 2, 3, 4, 5, 6, 7, u32::MAX] {
        for fields in [None, Some([0, 0])] {
            if index <= 6 && matches!(index, 1 | 5 | 6) == fields.is_some() {
                continue;
            }
            assert_eq!(
                encode_client_blocks_error(index, fields),
                Err(ReplayEncodeError::InvalidClientBlocksError)
            );
        }
    }
}
