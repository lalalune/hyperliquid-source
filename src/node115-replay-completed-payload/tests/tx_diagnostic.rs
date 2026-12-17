use node115_client_block_success::Error;
use node115_replay_completed_payload::{
    CompletedPayload, CompressionError, PayloadError, REPLAY_LIMIT, ReplayError, ReplayPayload,
    decode_completed_payload, diagnose_completed_payload,
};

#[test]
fn tx_charge_and_shortfall() {
    // The padded suffix keeps both integers on their native fast paths.
    for length in [
        4,
        5,
        REPLAY_LIMIT - 12,
        REPLAY_LIMIT - 11,
        u64::MAX - 12,
        u64::MAX - 11,
    ] {
        let mut wire = vec![1, 253];
        wire.extend(length.to_le_bytes());
        wire.extend([7; 4]);
        let mut lz4 = 32u32.to_le_bytes().to_vec();
        lz4.push(0xe0); // fourteen literal bytes
        lz4.extend(&wire);
        let got = diagnose_completed_payload(CompletedPayload::Plain(&wire)).unwrap();
        assert_eq!(
            got,
            diagnose_completed_payload(CompletedPayload::SizePrefixedLz4(&lz4)).unwrap()
        );
        let structural = decode_completed_payload(CompletedPayload::Plain(&wire)).unwrap();
        assert_eq!(got.decoder_input_len, wire.len());
        assert_eq!(
            (got.consumed, got.charged),
            (structural.consumed, structural.charged)
        );
        let category = match &got.result {
            Ok(ReplayPayload::Tx(body)) => {
                assert_eq!(body, &[7; 4]);
                "tx"
            }
            Err(PayloadError::InvalidBytesLength) => {
                assert_eq!(
                    structural.result,
                    Err(ReplayError::Decode(Error::UnexpectedEnd {
                        additional: length as usize - 4,
                    }))
                );
                "short"
            }
            Err(PayloadError::Replay(ReplayError::Decode(Error::U64(error)))) => {
                assert_eq!(format!("{error:?}"), "Limit");
                "limit"
            }
            other => panic!("{other:?}"),
        };
        println!(
            "tx-case {length} {category} {} {}",
            got.consumed, got.charged
        );
        assert_eq!(
            category,
            if length == 4 {
                "tx"
            } else if length <= REPLAY_LIMIT - 12 {
                "short"
            } else {
                "limit"
            }
        );
    }
}

#[test]
fn compression_precedes_diagnostics() {
    let bytes = (REPLAY_LIMIT as u32 + 1).to_le_bytes();
    assert_eq!(
        diagnose_completed_payload(CompletedPayload::SizePrefixedLz4(&bytes)),
        Err(CompressionError::Limit)
    );
}
