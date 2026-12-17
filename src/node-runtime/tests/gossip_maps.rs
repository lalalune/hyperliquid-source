//! Startup 0x56471b0. Feed the original wire row order and compare every
//! call to the recovery boundary plus the final status against the ELF trace.
use net_utils::WireSignature;
use node_runtime::{Chain, StateMapPolicy, StateQuorum};
use std::collections::BTreeMap;

fn address(text: &str) -> [u8; 20] {
    assert!(text.len() <= 40 && text.len().is_multiple_of(2));
    let mut address = [0; 20];
    for i in 0..text.len() / 2 {
        address[20 - text.len() / 2 + i] = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap();
    }
    address
}

fn entries(text: &str) -> impl Iterator<Item = (&str, &str)> {
    text.split(',')
        .filter(|s| !s.is_empty())
        .map(|s| s.split_once('=').unwrap())
}

fn signature(text: &str) -> WireSignature {
    let id = text.parse::<u8>().unwrap();
    WireSignature::from_bytes(std::array::from_fn(|i| id.wrapping_add(i as u8)))
}

fn rows(text: &str) -> Vec<([u8; 20], WireSignature)> {
    entries(text)
        .map(|(k, v)| (address(k), signature(v)))
        .collect()
}

#[test]
fn peer_maps_match_key_order_recovery_and_quorum() {
    let data =
        include_str!("../../../research/work-items/RE-012-node115-gossip-map-quorum/cases.tsv");
    let mut total = 0;
    for (index, line) in data.lines().skip(1).enumerate() {
        let cols: Vec<_> = line.split('\t').collect();
        let chain = [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet]
            [cols[1].parse::<usize>().unwrap()];
        let fraction = f64::from_bits(u64::from_str_radix(cols[3], 16).unwrap());
        let signers: BTreeMap<_, _> = entries(cols[4])
            .map(|(k, v)| (address(k), address(v)))
            .collect();
        let policy = StateMapPolicy {
            signers: &signers,
            fraction,
        };
        let left = rows(cols[5]);
        let right = rows(cols[6]);
        let mut calls = entries(cols[7]);
        let accepted = StateQuorum::Maps {
            left: &left,
            right: &right,
        }
        .check(chain, policy, |sig| {
            let (id, expected) = calls
                .next()
                .unwrap_or_else(|| panic!("extra recovery at {index}"));
            assert_eq!(*sig, signature(id), "case {index}");
            (expected != "-").then(|| address(expected))
        });
        assert_eq!(calls.next(), None, "missing recovery at {index}");
        assert_eq!(
            if accepted { 0x44 } else { 0x3d },
            cols[8].parse::<u8>().unwrap(),
            "case {index} {}",
            cols[0]
        );
        total += 1;
    }
    assert_eq!(total, 1223);
}
