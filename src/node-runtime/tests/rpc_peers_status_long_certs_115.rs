//! RE-012 #11360: differential replay of all 52 `GossipRpcResponse` vectors
//! (`Peers`, `GossipStatus`, and `ClientBlocks` with errors, long certificates
//! 4..129 signers across short->long sort & array->tree, and valid/invalid block
//! timestamps) from `research/work-items/RE-012-i11360-rpc-peers-status-long-certs-w1/vectors.tsv`
//! against clean-room Rust (`net_utils::GossipRpcResponse` and
//! `node_runtime::gossip_rpc::{decode_client_blocks, wire}`).

use bincode_fork::{
    AllowedEnumVariants, Decode, DecodeError, DecoderImpl, SliceReader, encode_to_vec, standard,
};
use net_utils::{ClientBlocksError, GossipRpcResponse, GossipStatus};
use node_runtime::gossip_rpc::{decode_client_blocks, wire};
use node115_replay_wire_encoder::encode_client_blocks;

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-012-i11360-rpc-peers-status-long-certs-w1/vectors.tsv"
);

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn diagnostic(error: &DecodeError) -> String {
    match error {
        DecodeError::UnexpectedEnd { additional } => format!("short:{additional}"),
        DecodeError::InvalidBytesLength => "bytes".into(),
        DecodeError::LimitExceeded => "limit".into(),
        DecodeError::InvalidIntegerType { expected, found } => {
            format!("integer:{}:{}", expected.as_raw(), found.as_raw())
        }
        DecodeError::UnexpectedVariant {
            type_name,
            found,
            allowed: AllowedEnumVariants::Range { min, max },
        } => format!("variant:{found}:{min}:{max}:{type_name}"),
        DecodeError::InvalidBooleanValue(found) => format!("bool:{found}"),
        DecodeError::OtherString(text) => format!("text:{text}"),
        other => panic!("unexpected diagnostic {other:?}"),
    }
}

fn err_tag(err: ClientBlocksError) -> u8 {
    match err {
        ClientBlocksError::PeerOnlyRequest => 0,
        ClientBlocksError::InvalidRange { .. } => 1,
        ClientBlocksError::RangeTooLarge => 2,
        ClientBlocksError::RateLimited => 3,
        ClientBlocksError::NoClientBlocks => 4,
        ClientBlocksError::RoundTooSmall { .. } => 5,
        ClientBlocksError::RoundTooLarge { .. } => 6,
    }
}

/// Replay one `GossipRpcResponse` wire payload, returning
/// `(charged, unread_bytes, result_label, re_encoded_bytes)`.
fn replay_response(body: &[u8], limit: u64) -> (u64, usize, String, Option<Vec<u8>>) {
    let config = standard().with_limit_bytes(limit);
    let mut decoder = DecoderImpl::new(SliceReader::new(body), config);
    // Peek outer tag via decoder to mirror #115 0x5aac7c0 exactly.
    let outer = match decoder.read_u32() {
        Ok(v) => v,
        Err(e) => {
            return (
                decoder.bytes_read(),
                decoder.reader().remaining().len(),
                diagnostic(&e),
                None,
            );
        }
    };
    if outer == 0 {
        let inner = match decoder.read_u32() {
            Ok(v) => v,
            Err(e) => {
                return (
                    decoder.bytes_read(),
                    decoder.reader().remaining().len(),
                    diagnostic(&e),
                    None,
                );
            }
        };
        if inner == 0 {
            let metered = wire::decode_payload_prefix_metered(
                decoder.reader().remaining(),
                Some(limit),
                decoder.bytes_read(),
            );
            let charged = metered.charged;
            let left = metered.remaining.len();
            return match metered.result {
                Ok(clients) => {
                    // Also cross-check through public `decode_client_blocks` (normalizes maps).
                    let normalized = decode_client_blocks(body, limit)
                        .expect("decode_client_blocks ok")
                        .expect("ClientBlocks::Ok");
                    assert_eq!(normalized.len(), clients.len());
                    let refs: Vec<_> = normalized.iter().collect();
                    let encoded = encode_client_blocks(&refs).unwrap();
                    (charged, left, format!("cb:ok:{}", normalized.len()), Some(encoded))
                }
                Err(err) => {
                    assert!(decode_client_blocks(body, limit).is_err());
                    let diag = match err {
                        wire::Error::InvalidTimestamp { seconds, nanoseconds } => {
                            format!("text:invalid time secs={seconds} nsecs={nanoseconds}")
                        }
                        wire::Error::UnexpectedEnd { additional } => format!("short:{additional}"),
                        other => format!("cb-err:{other:?}"),
                    };
                    (charged, left, diag, None)
                }
            };
        }
    }

    // For Peers (tag 1), GossipStatus (tag 2), ClientBlocks(Err) (tag 0,1), and invalid tags,
    // decode directly through `net_utils::GossipRpcResponse`.
    let mut dec = DecoderImpl::new(SliceReader::new(body), config);
    let res = GossipRpcResponse::decode(&mut dec);
    let (charged, left) = (dec.bytes_read(), dec.reader().remaining().len());
    match res {
        Ok(value) => {
            let label = match &value {
                GossipRpcResponse::ClientBlocks(Err(e)) => format!("cb:err:{}", err_tag(*e)),
                GossipRpcResponse::ClientBlocks(Ok(_)) => unreachable!("handled above"),
                GossipRpcResponse::Peers(_) => "peers".into(),
                GossipRpcResponse::GossipStatus(None) => "status:none".into(),
                GossipRpcResponse::GossipStatus(Some(GossipStatus {
                    latest_consensus_round: None,
                    ..
                })) => "status:some:none".into(),
                GossipRpcResponse::GossipStatus(Some(GossipStatus {
                    latest_consensus_round: Some(r),
                    ..
                })) => format!("status:some:{r}"),
            };
            let encoded = encode_to_vec(&value, standard()).unwrap();
            (charged, left, label, Some(encoded))
        }
        Err(err) => (charged, left, diagnostic(&err), None),
    }
}

#[test]
fn replays_all_52_115_gossip_rpc_response_vectors() {
    let mut count = 0usize;
    let mut failures = Vec::new();
    for line in VECTORS.lines().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        let [case, input_hex, limit_s, charged_s, left_s, expected_res, encoded_s] = cols[..] else {
            panic!("bad vector row: {line}");
        };
        let body = unhex(input_hex);
        let limit: u64 = limit_s.parse().unwrap();
        let expected_wire = match encoded_s {
            "-" => None,
            "=" => Some(body.clone()),
            hex => Some(unhex(hex)),
        };
        let expected = (
            charged_s.parse::<u64>().unwrap(),
            left_s.parse::<usize>().unwrap(),
            expected_res.to_string(),
            expected_wire,
        );
        let actual = replay_response(&body, limit);
        if actual != expected {
            failures.push(format!(
                "{case}:\n  actual:   (charged={}, left={}, res={:?}, wire_len={:?})\n  expected: (charged={}, left={}, res={:?}, wire_len={:?})",
                actual.0,
                actual.1,
                actual.2,
                actual.3.as_ref().map(|v| v.len()),
                expected.0,
                expected.1,
                expected.2,
                expected.3.as_ref().map(|v| v.len()),
            ));
        }
        count += 1;
    }
    assert_eq!(failures, Vec::<String>::new(), "mismatches:\n{}", failures.join("\n"));
    assert_eq!(count, 52);
}
