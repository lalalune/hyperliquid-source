//! #115 GossipRpcResponse tag 2, outer marker 0x5aac85e and inner marker 0x5aabe09.
use bincode_fork::{AllowedEnumVariants, Decode, DecodeError, DecoderImpl, SliceReader, standard};
use net_utils::{GossipRpcResponse, GossipStatus, Hardfork};

fn read(wire: &[u8], limit: u64) -> (Result<GossipRpcResponse, DecodeError>, usize, u64) {
    let mut decoder = DecoderImpl::new(SliceReader::new(wire), standard().with_limit_bytes(limit));
    let result = GossipRpcResponse::decode(&mut decoder);
    let consumed = wire.len() - decoder.reader().remaining().len();
    (result, consumed, decoder.bytes_read())
}

fn check_marker(prefix: &[u8], charge: u64, type_name: &'static str) {
    assert_eq!(
        read(prefix, charge),
        (
            Err(DecodeError::UnexpectedEnd { additional: 1 }),
            prefix.len(),
            charge
        )
    );
    for marker in 2..=255u8 {
        let mut wire = prefix.to_vec();
        wire.extend([marker, 99]);
        assert_eq!(
            read(&wire, charge - 1),
            (Err(DecodeError::LimitExceeded), prefix.len(), charge)
        );
        let error = DecodeError::UnexpectedVariant {
            type_name,
            allowed: &AllowedEnumVariants::Range { min: 0, max: 1 },
            found: marker.into(),
        };
        assert_eq!(read(&wire, charge), (Err(error), prefix.len() + 1, charge));
    }
}

#[test]
fn outer_status_marker() {
    check_marker(
        &[2],
        5,
        "core::option::Option<node::gossip_rpc::GossipStatus>",
    );
    assert_eq!(
        read(&[2, 0, 99], 5),
        (Ok(GossipRpcResponse::GossipStatus(None)), 2, 5)
    );
}

#[test]
fn inner_round_marker() {
    check_marker(
        &[2, 1, 3, 4, 5, 6],
        38,
        "core::option::Option<l1::node_types::round::Round>",
    );
    for (marker, round, consumed, charge) in [(0, None, 7, 38), (1, Some(7), 8, 46)] {
        let status = GossipStatus {
            hardfork_height: 3,
            latest_height: 4,
            hardfork: Hardfork {
                version: 5,
                round: 6,
            },
            latest_consensus_round: round,
        };
        assert_eq!(
            read(&[2, 1, 3, 4, 5, 6, marker, 7, 99], charge),
            (
                Ok(GossipRpcResponse::GossipStatus(Some(status))),
                consumed,
                charge
            )
        );
    }
}
