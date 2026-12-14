//! Compare the full decision at #115 0x50da0e0 with the two signer sets
//! and compact JSON bytes exported by the signed artifact interpreter.
use std::collections::BTreeMap;

use net_utils::WireSignature;
use node_runtime::{Chain, GossipArtifacts, NodeError, SignedGossipArtifact, StateQuorum};
use node115_abci::blake3::blake3_hash;

fn bytes<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), N * 2);
    std::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
}

fn ids(text: &str) -> Vec<u8> {
    text.split(',')
        .filter(|s| !s.is_empty())
        .map(|s| s.parse().unwrap())
        .collect()
}

fn row(id: u8) -> WireSignature {
    WireSignature::from_bytes(std::array::from_fn(|i| id.wrapping_add(i as u8)))
}

fn rows(text: &str) -> Vec<WireSignature> {
    ids(text).into_iter().map(row).collect()
}

#[test]
fn signed_artifact_matches_node_115() {
    let data = include_str!(
        "../../../research/work-items/RE-012-node115-gossip-signed-artifact/cases.tsv"
    );
    let mut total = 0;
    let mut accepted = 0;
    for (i, line) in data.lines().skip(1).enumerate() {
        let fields: Vec<_> = line.split('\t').collect();
        assert_eq!(fields.len(), 10);
        let chain = [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet]
            [fields[0].parse::<usize>().unwrap()];
        let first = rows(fields[2]);
        let second = rows(fields[3]);
        let artifact = SignedGossipArtifact {
            payload: fields[1].as_bytes(),
            first: &first,
            second: &second,
        };
        let expected = fields[4].parse().ok();
        let addresses: BTreeMap<u8, Option<[u8; 20]>> = fields[5]
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|pair| {
                let (id, signer) = pair.split_once('=').unwrap();
                (id.parse().unwrap(), (signer != "-").then(|| bytes(signer)))
            })
            .collect();
        let digest = bytes(fields[7]);
        assert_eq!(blake3_hash(fields[6].as_bytes()), digest, "case {i}");
        let mut trace = Vec::new();
        let result = artifact.verify_with(chain, expected, |signature, input| {
            let id = signature.to_bytes()[0];
            assert_eq!(*signature, row(id));
            assert_eq!(*input, digest, "case {i} {}", fields[1]);
            trace.push(id);
            addresses[&id]
        });
        assert_eq!(trace, ids(fields[8]), "case {i} {result:?}");
        match fields[9] {
            "decode" => assert!(
                matches!(result, Err(NodeError::Config(_))),
                "case {i} {result:?}"
            ),
            s if s == "duplicate key" || s.starts_with("invalid ") => {
                assert_eq!(result.unwrap_err(), NodeError::Config(s.into()), "case {i}")
            }
            s => {
                let artifact = result.unwrap_or_else(|e| panic!("case {i} {e:?}"));
                let fields: Vec<_> = s.split('|').collect();
                let signers: BTreeMap<[u8; 20], [u8; 20]> = fields[3]
                    .split(',')
                    .filter(|p| !p.is_empty())
                    .map(|p| {
                        let (key, signer) = p.split_once('=').unwrap();
                        (bytes(key), bytes(signer))
                    })
                    .collect();
                assert_eq!(artifact.index, fields[0].parse::<u64>().unwrap());
                assert_eq!(
                    artifact.fraction.to_bits(),
                    u64::from_str_radix(fields[1], 16).unwrap()
                );
                assert_eq!(
                    artifact.oqf.map(f64::to_bits),
                    u64::from_str_radix(fields[2], 16).ok()
                );
                assert_eq!(artifact.signers, signers, "case {i}");
                accepted += 1;
            }
        }
        total += 1;
    }
    assert_eq!((total, accepted), (326, 118));
}

#[test]
fn authenticate_before_replacing_the_policy_used_by_votes() {
    let first = [row(1), row(2)];
    let second = [row(11)];
    let a = bytes("c25c4a1e3872f4d601d70b5db85604f7039ece56");
    let b = bytes("e92d5afedaf9eab98a70b7b0118b7187c1292c5c");
    let c = bytes("2572e75876173e8892c76437abc0dbcc41e71397");
    let recover = |sig: &WireSignature| match sig.to_bytes()[0] {
        1 => Some(a),
        2 => Some(b),
        11 => Some(c),
        _ => None,
    };
    let payload = br#"{"hyperliquid_index":8,"c":{"NodeArtifact":{"hf":0,"vts":{},"oqf":1}}}"#;
    let cache = SignedGossipArtifact {
        payload,
        first: &first,
        second: &second,
    };
    let current = GossipArtifacts::load(Chain::Testnet, |chain| {
        cache.verify_with(chain, None, |sig, digest| {
            (*digest == blake3_hash(payload))
                .then(|| recover(sig))
                .flatten()
        })
    })
    .unwrap();
    let left = [([1; 20], row(1)), ([2; 20], row(2))];
    let vote = || {
        StateQuorum::Maps {
            left: &left,
            right: &[],
        }
        .check_current(&current, recover)
    };
    assert!(vote());
    let update = SignedGossipArtifact {
        payload: br#"{"hyperliquid_index":9,"c":{"NodeArtifact":{"vts":{},"hf":1,"oqf":0}}}"#,
        ..cache
    };
    assert!(!current.refresh(8, |_, _| unreachable!()).unwrap());
    for invalid in [
        SignedGossipArtifact {
            second: &[],
            ..update
        },
        SignedGossipArtifact {
            first: &[],
            ..update
        },
        cache,
    ] {
        assert!(
            current
                .refresh(9, |chain, i| invalid.verify_with(
                    chain,
                    Some(i),
                    |sig, _| recover(sig)
                ))
                .is_err()
        );
        assert_eq!(current.snapshot().index, 8);
        assert!(vote());
    }
    assert!(
        current
            .refresh(9, |chain, i| update.verify_with(
                chain,
                Some(i),
                |sig, _| recover(sig)
            ))
            .unwrap()
    );
    assert_eq!(current.snapshot().index, 9);
    assert!(!vote());
}
