//! Differential checks against interpreted #115 ClientBlocks reader and writer paths.
use bincode_fork::de::GossipResponseWire;
use bincode_fork::{
    AllowedEnumVariants, Decode, DecodeError, DecoderImpl, SliceReader, encode_to_vec, standard,
};
use net_utils::{ClientBlocksError, GossipRpcRequest, GossipRpcResponse};
use node_runtime::NodeError;
use node_runtime::gossip_rpc::{GossipRpc, decode_client_blocks};
use std::net::Ipv4Addr;

const CASES: &str =
    include_str!("../../../research/work-items/RE-012-i11360-client-reply-results/vectors.tsv");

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
        DecodeError::LimitExceeded => "limit".into(),
        DecodeError::InvalidIntegerType { expected, found } => {
            format!("integer:{}:{}", expected.as_raw(), found.as_raw())
        }
        DecodeError::UnexpectedVariant {
            type_name,
            found,
            allowed: AllowedEnumVariants::Range { min, max },
        } => format!("variant:{found}:{min}:{max}:{type_name}"),
        other => panic!("unexpected diagnostic {other:?}"),
    }
}

fn server(error: ClientBlocksError) -> String {
    use ClientBlocksError::*;
    match error {
        PeerOnlyRequest => "server:0".into(),
        InvalidRange {
            start_round,
            end_round,
        } => format!("server:1:{start_round}:{end_round}"),
        RangeTooLarge => "server:2".into(),
        RateLimited => "server:3".into(),
        NoClientBlocks => "server:4".into(),
        RoundTooSmall {
            start_round,
            first_parent_round,
        } => {
            format!("server:5:{start_round}:{first_parent_round}")
        }
        RoundTooLarge {
            end_round,
            max_round,
        } => format!("server:6:{end_round}:{max_round}"),
    }
}

#[test]
fn interpreted_client_replies() {
    let mut writes = 0;
    for line in CASES.lines().skip(1) {
        let cols: Vec<_> = line.split('\t').collect();
        let [input, limit, charged, left, result, encoded] = cols[..] else {
            panic!("bad vector {line}");
        };
        let bytes = unhex(input);
        let limit = limit.parse().unwrap();
        let mut decoder =
            DecoderImpl::new(SliceReader::new(&bytes), standard().with_limit_bytes(limit));
        let reference = GossipResponseWire::decode(&mut decoder);
        assert_eq!(
            decoder.bytes_read(),
            charged.parse::<u64>().unwrap(),
            "{line}"
        );
        assert_eq!(
            decoder.reader().remaining().len(),
            left.parse::<usize>().unwrap(),
            "{line}"
        );

        let reply = decode_client_blocks(&bytes, limit);
        if encoded == "-" {
            let error = reference.unwrap_err();
            assert_eq!(diagnostic(&error), result, "{line}");
            assert_eq!(
                reply,
                Err(NodeError::GossipRpc(error.to_string())),
                "{line}"
            );
            continue;
        }
        assert!(
            matches!(reference, Ok(GossipResponseWire::ClientBlocks(_))),
            "{line}"
        );
        let wire = match reply.unwrap() {
            Err(error) => {
                assert_eq!(server(error), result, "{line}");
                encode_to_vec(GossipRpcResponse::ClientBlocks(Err(error)), standard()).unwrap()
            }
            Ok(clients) => {
                assert_eq!(format!("clients:{}", clients.len()), result, "{line}");
                if clients.is_empty() {
                    node115_replay_wire_encoder::encode_client_blocks(&[]).unwrap()
                } else {
                    // Exercise the actual cache and server writer without opening a socket.
                    let mut rpc = GossipRpc::default();
                    let end_height = 17 + clients.len() as u64;
                    for client in clients {
                        assert_eq!(client.block.signature.limbs[0], 9);
                        assert_eq!(client.block.header.address[0], 0xab);
                        rpc.retain_client(client);
                    }
                    rpc.respond(
                        Ipv4Addr::LOCALHOST,
                        &GossipRpcRequest::ClientBlocks {
                            start_height: 18,
                            end_height,
                        },
                    )
                    .unwrap()
                }
            }
        };
        assert_eq!(wire, unhex(encoded), "{line}");
        writes += 1;
    }
    assert_eq!((CASES.lines().skip(1).count(), writes), (65, 24));
}
