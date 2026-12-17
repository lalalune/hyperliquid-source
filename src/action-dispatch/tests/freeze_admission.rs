//! #115 freeze gate, pair helper and sorted key iteration at 0x2c202b0.
use action_dispatch::{
    action_wire::Address,
    checks::{AdmissionKey, Market, Selection, SpotState},
};
use std::collections::BTreeSet;

fn user(index: u8) -> Address {
    let mut address = std::array::from_fn(|i| i as u8);
    address[0] = 0x81;
    address[19] = index;
    address
}

fn frozen(token: u8, fixture: &str) -> Option<BTreeSet<Address>> {
    match fixture {
        // Modes zero and two have populated but inactive trees in the target fixture.
        "0" | "2" => None,
        "1" => Some((1..=23).map(|i| user(2 * i + token)).collect()),
        "3" => Some(BTreeSet::new()),
        _ => panic!("unknown token fixture"),
    }
}

fn key(value: &str) -> AdmissionKey {
    let (tag, payload) = value.split_once(':').unwrap();
    let i: usize = payload.parse().unwrap();
    match tag {
        "0" => AdmissionKey::Market(Market::Perp(i)),
        "1" => AdmissionKey::Market(Market::Spot(i)),
        "2" => AdmissionKey::Dex(i),
        "4" => AdmissionKey::Token(i),
        "5" => AdmissionKey::Outcome,
        "6" => AdmissionKey::Explicit(i != 0),
        _ => panic!("invalid key"),
    }
}

#[test]
fn freeze_gate_replays_empty_leaf_and_internal_nodes() {
    let cases = include_str!(
        "../../../research/work-items/RE-010-node115-dispatch-admission/freeze/vectors.tsv"
    );
    let mut counts = [0usize; 4];
    for line in cases.lines().skip(1) {
        let [id, a, b, raw, expected, _, _] =
            line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let spot = SpotState {
            pairs: vec![[0, 1], [1, 0], [0, 2], [2, 0]],
            frozen: vec![frozen(0, a), frozen(1, b)],
            ..SpotState::default()
        };
        let addr = user(id.parse().unwrap());
        let keys = raw.split_terminator(',').map(key).collect::<Selection>();
        assert!(keys.iter().copied().eq(raw.split_terminator(',').map(key)));
        let run = || spot.check_frozen(&addr, &keys);
        match expected {
            "0x1a2" => {
                assert_eq!(run(), Ok(()), "{line}");
                counts[0] += 1;
            }
            "0x16e" => {
                assert_eq!(run(), Err(0x16e), "{line}");
                counts[1] += 1;
            }
            "pair" | "token" => {
                // Distinguish pair and token index failures even when both
                // appear in the same set. The two fixture lengths differ.
                let failure = std::panic::catch_unwind(run).expect_err(line);
                let message = failure.downcast_ref::<String>().expect("index failure");
                let length = if expected == "pair" {
                    spot.pairs.len()
                } else {
                    spot.frozen.len()
                };
                assert!(
                    message.contains(&format!("index out of bounds: the len is {length} ")),
                    "{line}: {message}"
                );
                counts[2 + usize::from(expected == "token")] += 1;
            }
            _ => panic!("unknown result"),
        }
    }
    assert_eq!(counts, [916, 180, 360, 720]);
}
