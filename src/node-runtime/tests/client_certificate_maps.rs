//! #11360 ClientBlocks certificate constructors, using interpreted #115 reply pairs.
use bincode_fork::de::GossipResponseWire;
use bincode_fork::{AllowedEnumVariants, Decode, DecodeError, DecoderImpl, SliceReader, standard};
use net_utils::GossipRpcRequest;
use node_runtime::NodeError;
use node_runtime::gossip_rpc::{GossipRpc, decode_client_blocks, wire};
use node115_replay_wire_encoder::encode_client_blocks;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

const CASES: &str =
    include_str!("../../../research/work-items/RE-012-i11360-client-certificate-maps/vectors.tsv");

fn bytes(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn interpreted_votes_survive_cache_and_writer() {
    let mut writes = 0;
    let mut changes = 0;
    for row in CASES.lines().skip(1) {
        let cols: Vec<_> = row.split('\t').collect();
        let [case, input, limit, charge, left, result, encoded] = cols[..] else {
            panic!("{row}");
        };
        if encoded == "-" {
            continue;
        }
        assert_eq!(result, "clients:1");
        let body = bytes(input);
        let limit = limit.parse::<u64>().unwrap();
        let before = wire::decode_payload_prefix_metered(&body[2..], Some(limit), 8);
        assert_eq!(before.charged, charge.parse::<u64>().unwrap(), "{case}");
        assert_eq!(
            before.remaining.len(),
            left.parse::<usize>().unwrap(),
            "{case}"
        );
        let clients = decode_client_blocks(&body, limit).unwrap().unwrap();
        let expected = bytes(encoded);
        // The lower-level reader retains wire order. The native output describes
        // the map after all rows have been charged and duplicate keys resolved.
        assert_eq!(
            clients,
            wire::decode_payload_prefix(&expected[2..]).result.unwrap(),
            "{case}"
        );
        let original = before.result.unwrap();
        assert_eq!(
            encode_client_blocks(&[&original[0]]).unwrap(),
            body,
            "{case}"
        );
        assert_eq!(clients != original, body != expected, "{case}");
        assert!(
            decode_client_blocks(&body, before.charged - 1).is_err(),
            "{case}"
        );
        let mut rpc = GossipRpc::default();
        rpc.retain_client(clients.into_iter().next().unwrap());
        let round = rpc.cached_rounds().unwrap().1;
        let request = GossipRpcRequest::ClientBlocks {
            start_height: round,
            end_height: round,
        };
        assert_eq!(
            rpc.respond(Ipv4Addr::LOCALHOST, &request).unwrap(),
            expected,
            "{case}"
        );
        writes += 1;
        changes += usize::from(body != expected);
    }
    assert_eq!((writes, changes), (23, 17));
}

#[test]
fn parent_errors_preserve_native_fields_and_charge_order() {
    let mut errors = 0;
    for row in CASES.lines().skip(1) {
        let cols: Vec<_> = row.split('\t').collect();
        let [case, input, limit, charge, left, result, "-"] = cols[..] else {
            continue;
        };
        let body = bytes(input);
        let limit = limit.parse().unwrap();
        let mut decoder =
            DecoderImpl::new(SliceReader::new(&body), standard().with_limit_bytes(limit));
        let err = GossipResponseWire::decode(&mut decoder).unwrap_err();
        let observed = match &err {
            DecodeError::UnexpectedEnd { additional } => format!("short:{additional}"),
            DecodeError::LimitExceeded => "limit".into(),
            DecodeError::InvalidIntegerType { expected, found } => {
                format!("integer:{}:{}", expected.as_raw(), found.as_raw())
            }
            DecodeError::UnexpectedVariant {
                type_name,
                found,
                allowed: AllowedEnumVariants::Range { min, max },
            } => format!("variant:{found}:{min}:{max}:{type_name}"),
            other => panic!("{other:?}"),
        };
        assert_eq!(observed, result, "{case}");
        assert_eq!(decoder.bytes_read(), charge.parse::<u64>().unwrap());
        assert_eq!(
            decoder.reader().remaining().len(),
            left.parse::<usize>().unwrap()
        );
        assert_eq!(
            decode_client_blocks(&body, limit),
            Err(NodeError::GossipRpc(err.to_string())),
            "{case}"
        );
        errors += 1;
    }
    assert_eq!(errors, 11);
}

#[test]
fn last_vote_wins_across_short_sort_and_tree_boundaries() {
    let raw = CASES
        .lines()
        .find(|s| s.starts_with("tc-\t"))
        .unwrap()
        .split('\t')
        .nth(1)
        .unwrap();
    let mut fixture = decode_client_blocks(&bytes(raw), 4096)
        .unwrap()
        .unwrap()
        .pop()
        .unwrap();
    for count in [19, 20, 21, 63, 64, 65, 66, 129] {
        let wire::Parent::Timeout { certificate, .. } = &mut fixture.block.header.parent else {
            panic!();
        };
        let mut expected = BTreeMap::new();
        let mut quorum = BTreeMap::new();
        certificate.quorum_certificate.votes.clear();
        certificate.votes.clear();
        for i in 0..count {
            let signer = [if i + 1 == count { count } else { count - i }; 20];
            let vote = wire::TimeoutVote {
                signer,
                field: u64::from(i),
                signature: wire::Signature {
                    limbs: [u64::from(i); 8],
                    recovery: i,
                },
            };
            let qc_vote = wire::QuorumVote {
                signer,
                signature: vote.signature,
            };
            quorum.insert(signer, qc_vote);
            certificate.quorum_certificate.votes.push(qc_vote);
            expected.insert(signer, vote);
            certificate.votes.push(vote);
        }
        let body = encode_client_blocks(&[&fixture]).unwrap();
        let clients = decode_client_blocks(&body, 100_000).unwrap().unwrap();
        let wire::Parent::Timeout { certificate, .. } = &clients[0].block.header.parent else {
            panic!();
        };
        assert_eq!(
            certificate.votes,
            expected.into_values().collect::<Vec<_>>()
        );
        assert_eq!(
            certificate.quorum_certificate.votes,
            quorum.into_values().collect::<Vec<_>>()
        );
    }
}
