//! #115 0x1506e40 / 0x1507680. Cases evaluated by the offline interpreter
//! with public recovery outcomes injected at the 0x1536a90 boundary.
use net_utils::WireSignature;
use node_runtime::{Chain, StateQuorum, StateVote, state_signature_quorum};
use node115_nested_certificate_decision::recover::Secp256k1;
use std::cell::Cell;

#[test]
fn signer_lists_match_recovered_addresses_in_order() {
    let cases =
        include_str!("../../../research/work-items/RE-012-node115-gossip-signer-quorum/cases.tsv");
    let mut total = 0;
    for row in cases.lines().skip(1) {
        let cols: Vec<_> = row.split('\t').collect();
        let chain = [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet]
            [cols[1].parse::<usize>().unwrap()];
        let signers: Vec<_> = cols[3]
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|s| {
                (s != "-").then(|| {
                    std::array::from_fn(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
                })
            })
            .collect();
        let rows: Vec<_> = (1..=signers.len())
            .map(|i| WireSignature::from_bytes([i as u8; 65]))
            .collect();
        let gate = match cols[0] {
            "left" => StateQuorum::Left(&rows),
            "right" => StateQuorum::Right(&rows),
            _ => panic!("unknown list"),
        };
        let mut calls = 0;
        let result = gate.check_signatures(chain, |sig| {
            calls += 1;
            assert_eq!(sig.to_bytes(), [calls as u8; 65]);
            signers[calls - 1]
        });
        assert_eq!(calls, cols[5].parse::<usize>().unwrap());
        let result = result.unwrap();
        assert_eq!(result.has_quorum, cols[4] == "1", "{row}");
        assert_eq!(result.failed, cols[6].parse::<usize>().unwrap());
        assert_eq!(result.first_failed.is_some(), cols[7] == "1");
        assert_eq!(result.first_failed, cols[8].parse::<usize>().ok());
        total += 1;
    }
    assert_eq!(total, 1521);
}

#[test]
#[should_panic(expected = "non-testing local chain")]
fn local_first_list_fails_before_recovery() {
    let _ = StateQuorum::Left(&[]).check_signatures(Chain::Local, |_| unreachable!());
}

struct Curve(Cell<usize>);

impl Secp256k1 for Curve {
    fn recover(&self, r: &[u8; 32], s: &[u8; 32], id: u8, digest: &[u8; 32]) -> Option<[u8; 64]> {
        assert_eq!(*r, std::array::from_fn(|i| (31 - i) as u8));
        assert_eq!(*s, std::array::from_fn(|i| (63 - i) as u8));
        assert_eq!(*digest, [0x71; 32]);
        assert_eq!(id, (self.0.get() % 2) as u8);
        self.0.set(self.0.get() + 1);
        None
    }
}

#[test]
fn recovery_uses_both_scalars_and_the_vote_message() {
    let curve = Curve(Cell::new(0));
    let vote = StateVote {
        height: 37,
        l1_hash: [9; 32],
        message: [0x71; 32],
    };
    let check = state_signature_quorum(Chain::Mainnet, &curve);
    let rows = [0, 1, 2, 27, 28, 34, 35, 36].map(|v| {
        let mut bytes = std::array::from_fn(|i| i as u8);
        bytes[64] = v;
        WireSignature::from_bytes(bytes)
    });
    assert!(!check(&vote, StateQuorum::Left(&rows)));
    assert!(!check(&vote, StateQuorum::Right(&rows)));
    assert_eq!(curve.0.get(), 12);
    assert!(!check(
        &vote,
        StateQuorum::Maps {
            left: &[],
            right: &[]
        }
    ));
}
