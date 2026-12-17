use super::{StakeMap, publisher::address};
use node_runtime::{
    Chain,
    connections::ReplaySchedule,
    home_node::HomeNodeState,
    peer_sync::{
        ExecutionCandidates, ExecutionProjection, ExecutionValue, NvExecutionPublisher,
        NvExecutionSnapshot, NvStakeSnapshot,
    },
};
use node115_base::l1_map::L1Map;
use std::collections::BTreeSet;

type Head = Option<usize>;
type Rows = Vec<(u64, u32, u64)>;
type Source = Vec<(u64, (Head, Vec<(Head, Rows)>))>;
type Input = (
    Option<u64>,
    Source,
    Head,
    Vec<(u64, u64)>,
    Head,
    Vec<u64>,
    Vec<u64>,
    u64,
    u8,
    u64,
    bool,
    usize,
);
type Output = (
    Option<Rows>,
    Vec<u64>,
    Vec<u64>,
    u64,
    u8,
    u64,
    Vec<u64>,
    Vec<(String, u64)>,
);
const CASES: &str = include_str!(
    "../../../../research/work-items/RE-012-node115-gossip-validator-publication/cases.jsonl"
);

fn key(n: u64) -> [u8; 20] {
    let mut bytes = [0; 20];
    bytes[12..].copy_from_slice(&n.to_be_bytes());
    bytes
}

fn keys(items: Vec<u64>) -> BTreeSet<[u8; 20]> {
    items.into_iter().map(key).collect()
}

fn value(first: u32, n: u64) -> ExecutionValue {
    ExecutionValue {
        first,
        tail: n.to_le_bytes(),
    }
}

#[test]
fn the_expanded_publication_matches_the_received_or_disposed_message() {
    let mut counts = [0; 2];
    for (i, line) in CASES.lines().enumerate() {
        let (
            (
                local,
                source,
                _,
                sign,
                _,
                exclude,
                extra,
                state_word,
                state_flag,
                execution,
                closed,
                chain,
            ),
            (keyed, additional, signers, word, flag, round, excluded, weights),
        ): (Input, Output) = serde_json::from_str(line).unwrap();
        let mut home = HomeNodeState::new(
            [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet][chain],
        );
        for (k, v) in sign {
            home.signers.insert(key(k), key(v));
        }
        let tables: Vec<_> = source
            .into_iter()
            .map(|(k, (head, choices))| {
                let entries: Vec<_> = choices
                    .into_iter()
                    .map(|(tree, rows)| {
                        let mut m = match tree {
                            None => L1Map::Large(Default::default()),
                            Some(_) => L1Map::new(),
                        };
                        for (k, v, w) in rows {
                            if let L1Map::Large(map) = &mut m {
                                map.insert(key(k), value(v, w));
                            } else {
                                m.insert(key(k), value(v, w));
                            }
                        }
                        m
                    })
                    .collect();
                (key(k), head, entries)
            })
            .collect();
        let candidates: Vec<_> = tables
            .iter()
            .map(|(k, head, items)| {
                let view = match head {
                    Some(h) => {
                        let (first, second) =
                            items.split_at((items.len() + 1 - h).min(items.len()));
                        ExecutionCandidates::Ring(first, second)
                    }
                    None => ExecutionCandidates::Tree(items),
                };
                (*k, view)
            })
            .collect();
        let fields = ExecutionProjection {
            local: local.map(key),
            candidates: &candidates,
            home: &home,
            excluded: &keys(exclude),
            additional: &keys(extra),
            state_word,
            state_flag,
        };
        let stake = NvStakeSnapshot {
            weights: [(key(1), 10)].into(),
            ..Default::default()
        }
        .history_value(&home, 0, &Default::default());
        let view = NvExecutionSnapshot {
            jailed: &[(90, keys(vec![57]))],
            stakes: &[(91, stake)],
            execution,
            order: None,
            interval_ms: 0,
        };
        let mut publisher = NvExecutionPublisher {
            jailed_through: 88,
            stakes_through: 89,
        };
        let mut schedule = ReplaySchedule::default();
        schedule.interval_ms = 123;
        let sent = publisher.publish_message(view, fields, &mut schedule, |msg| {
            assert_eq!(msg.additional, keys(additional));
            assert_eq!(msg.signers, keys(signers));
            assert_eq!(msg.excluded, keys(excluded));
            assert_eq!(
                (msg.state_word, msg.state_flag, msg.update.execution),
                (word, flag, round)
            );
            assert_eq!(msg.update.jailed, vec![(90, keys(vec![57]))]);
            let [(91, stake)] = msg.update.stakes.as_slice() else {
                panic!()
            };
            assert!(stake.validators.is_empty());
            let StakeMap::Ring { rows, head: 0, len } = &stake.stakes else {
                panic!()
            };
            assert_eq!(*len, weights.len());
            for (row, (k, w)) in rows.iter().zip(weights) {
                assert_eq!((row.key, row.weight), (address(&k), w));
            }
            assert_eq!(msg.keyed.is_some(), keyed.is_some(), "case {i}");
            if let (Some(rows), Some(expected)) = (msg.keyed, keyed) {
                assert_eq!(rows.is_large(), expected.len() > 64);
                assert_eq!(rows.len(), expected.len());
                for ((k, v), (n, first, w)) in rows.iter().zip(expected) {
                    assert_eq!((*k, *v), (key(n), value(first, w)), "case {i}");
                }
            }
            counts[usize::from(closed)] += 1;
            !closed
        });
        assert_eq!(sent, !closed);
        assert_eq!(
            (publisher.jailed_through, publisher.stakes_through),
            (90, 91)
        );
        assert_eq!(schedule.interval_ms, 0);
    }
    assert_eq!(counts, [110, 52]);
}
