use super::{State, stake, state};
use chrono::{NaiveDateTime, TimeDelta};
use node_runtime::{
    connections::{ReplayConnections, ReplaySchedule},
    gossip_rpc::wire::ReplayPayload,
    net_utils::gossip::BroadcastGroup,
    peer_sync::{NvExecutionPublisher, NvExecutionSnapshot},
};
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    future::Future,
    net::Ipv4Addr,
    pin::pin,
    sync::Mutex,
    task::{Context, Poll, Waker},
};

const CASES: &str =
    include_str!("../../../../research/work-items/RE-012-node115-gossip-replay-state/cases.jsonl");
type Jailed = Vec<(u64, Vec<String>)>;
type StakeRows = Vec<(u64, Option<u64>)>;
type Slots = Vec<Option<u32>>;
type Layout = Option<[u64; 2]>;

#[derive(Deserialize)]
struct Input(
    Jailed,
    StakeRows,
    u64,
    Option<Slots>,
    u64,
    bool,
    Layout,
    Layout,
    u8,
);
#[derive(Deserialize)]
struct Output(
    ([u64; 2], Slots, u64),
    (Jailed, Vec<(u64, u64)>, u64),
    u64,
    u64,
);

pub(super) fn address(key: &str) -> [u8; 20] {
    assert_eq!(key.len(), 40);
    std::array::from_fn(|i| u8::from_str_radix(&key[2 * i..2 * i + 2], 16).unwrap())
}

fn jailed(rows: Jailed) -> Vec<(u64, BTreeSet<[u8; 20]>)> {
    rows.into_iter()
        .map(|(r, keys)| {
            let values = keys.iter().map(|k| address(k));
            (r, values.collect())
        })
        .collect()
}

fn order(rows: Slots) -> Vec<Option<Ipv4Addr>> {
    rows.into_iter()
        .map(|ip| ip.map(|word| Ipv4Addr::from(word.to_le_bytes())))
        .collect()
}

#[test]
fn prepared_updates_and_cutoffs_match_each_swap_and_push_or_drop() {
    let mut totals = (0, 0, 0);
    for line in CASES.lines() {
        let ([jailed_through, stakes_through], rows): ([u64; 2], Vec<(Input, Output)>) =
            serde_json::from_str(line).unwrap();
        let mut publisher = NvExecutionPublisher {
            jailed_through,
            stakes_through,
        };
        let mut schedule = ReplaySchedule {
            local_ip: Some(Ipv4Addr::LOCALHOST),
            order: vec![Some(Ipv4Addr::BROADCAST)],
            interval_ms: 777,
            override_active: true,
            overrides: [(Ipv4Addr::LOCALHOST, 17)].into(),
        };
        for (
            Input(j, s, e, slots, ms, closed, jl, sl, flag),
            Output((saved, expected_slots, interval), (ej, es, ee), permits, pending),
        ) in rows
        {
            assert!(flag <= 1);
            for (layout, len) in [(jl, j.len()), (sl, s.len())] {
                if let Some([cap, _]) = layout {
                    assert!(cap >= len as u64);
                }
            }
            let source_stakes: Vec<_> = s.into_iter().map(|(k, v)| (k, v.map(stake))).collect();
            let slots = slots.map(order);
            let view = NvExecutionSnapshot {
                jailed: &jailed(j),
                stakes: &source_stakes,
                execution: e,
                order: slots.as_deref(),
                interval_ms: ms,
            };
            let mut invoked = false;
            let accepted = publisher.publish(view, &mut schedule, |update| {
                assert_eq!(update.jailed, jailed(ej));
                assert_eq!(
                    update.stakes,
                    es.into_iter()
                        .map(|(k, v)| (k, stake(v)))
                        .collect::<Vec<_>>()
                );
                assert_eq!(update.execution, ee);
                totals.0 += update.jailed.len();
                totals.1 += update.stakes.len();
                totals.2 += 1;
                invoked = true;
                !closed
            });
            assert!(invoked);
            assert_eq!((permits, pending), if accepted { (2, 1) } else { (1, 0) });
            assert_eq!([publisher.jailed_through, publisher.stakes_through], saved);
            assert_eq!(schedule.order, order(expected_slots));
            assert_eq!(schedule.interval_ms, interval);
            assert_eq!(schedule.local_ip, Some(Ipv4Addr::LOCALHOST));
            assert!(schedule.override_active);
            assert_eq!(schedule.overrides, [(Ipv4Addr::LOCALHOST, 17)].into());
        }
    }
    assert_eq!(totals, (1159, 835, 305));
}

#[test]
fn closed_send_still_changes_the_next_relay_and_suppresses_previously_offered_rows() {
    let local = Ipv4Addr::LOCALHOST;
    let remote = Ipv4Addr::new(192, 0, 2, 1);
    let mut publisher = NvExecutionPublisher {
        jailed_through: 1,
        stakes_through: 2,
    };
    let mut schedule = ReplaySchedule {
        local_ip: Some(local),
        ..Default::default()
    };
    let snapshot = NvExecutionSnapshot {
        jailed: &[(4, [[1; 20]].into())],
        stakes: &[(7, Some(stake(3))), (8, None)],
        execution: 11,
        order: Some(&[Some(local), None, Some(remote), Some(remote)]),
        interval_ms: 50,
    };
    assert!(!publisher.publish(snapshot, &mut schedule, |_| false));
    let mut peers = ReplayConnections::default();
    peers.register(1, remote, BroadcastGroup::SplitClientBlocks, 3);
    let mut received = vec![];
    peers
        .relay(
            &ReplayPayload::Tx(vec![1, 2, 3]),
            || NaiveDateTime::MIN,
            || schedule.clone(),
            || panic!(),
            |id, (due, _)| {
                received.push((id, due - NaiveDateTime::MIN));
                true
            },
        )
        .unwrap();
    assert_eq!(received, [(1, TimeDelta::milliseconds(100))]);

    // Supply a fresh receiver for the next call, retaining both cutoffs.
    let live = Mutex::new(state(&(vec![], vec![], 0), 0));
    let (tx, rx) = std::sync::mpsc::channel();
    assert!(publisher.publish(
        NvExecutionSnapshot {
            jailed: &[(4, [[1; 20]].into())],
            stakes: &[(7, Some(stake(3))), (8, Some(stake(8)))],
            execution: 9,
            order: None,
            interval_ms: 40,
        },
        &mut schedule,
        |row| tx.send(row).is_ok()
    ));
    drop(tx);
    let mut worker = pin!(State::apply_execution_state(&live, |_| Poll::Ready(
        rx.try_recv().ok()
    )));
    assert!(
        worker
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
    );
    super::check(&live.lock().unwrap(), &(vec![], vec![(8, 8)], 9));
    assert!(schedule.order.is_empty());
    assert_eq!(schedule.interval_ms, 40);
}

#[test]
fn starts_with_live_maxima_even_when_bases_and_execution_are_larger() {
    use super::Rounds;
    type Setup = (Vec<u64>, Vec<u64>, Layout, Layout, Option<Slots>, u64);
    const STARTS: &str = include_str!(
        "../../../../research/work-items/RE-012-node115-gossip-replay-state/startup.jsonl"
    );
    assert_eq!(STARTS.lines().count(), 80);
    for line in STARTS.lines() {
        let ((j, s, _, layout, slots, ms), (cutoffs, expected_order, expected_ms)): (
            Setup,
            ([u64; 2], Slots, u64),
        ) = serde_json::from_str(line).unwrap();
        let mut initial = state(&(vec![], vec![], u64::MAX), 0);
        initial.proposers.jailed = j.into_iter().map(|r| (r, BTreeSet::new())).collect();
        initial.history.rounds = match layout {
            Some([cap, head]) => {
                let mut rows = vec![(u64::MAX, stake(99)); cap as usize];
                for (i, &key) in s.iter().enumerate() {
                    rows[(head as usize + i) % cap as usize] = (key, stake(1));
                }
                Rounds::ring(rows, head as usize, s.len()).unwrap()
            }
            None => Rounds::tree(s.into_iter().map(|key| (key, stake(1)))),
        };
        let mut settings = ReplaySchedule::default();
        let publisher =
            NvExecutionPublisher::start(&initial, &mut settings, slots.map(order).as_deref(), ms);
        assert_eq!(
            [publisher.jailed_through, publisher.stakes_through],
            cutoffs
        );
        assert_eq!(settings.order, order(expected_order));
        assert_eq!(settings.interval_ms, expected_ms);
    }
}

#[test]
fn checkpoint_builds_execution_context_before_publisher_cutoffs() {
    use super::Rounds;
    use node_runtime::{
        Chain,
        home_node::{HomeNodeCheck, HomeNodeState},
        net_utils::rw_lock::ProfiledRwLock,
    };
    type Source = (
        usize,
        [u64; 2],
        u64,
        Vec<(String, String)>,
        Option<usize>,
        Jailed,
        StakeRows,
        Layout,
        Layout,
    );
    type Expected = (
        Jailed,
        Vec<(u64, u64)>,
        u64,
        u64,
        [u64; 2],
        u64,
        u64,
        Vec<String>,
        u64,
    );
    const INITIAL: &str = include_str!(
        "../../../../research/work-items/RE-012-node115-gossip-execution-startup/cases.jsonl"
    );
    let mut count = [0; 4];
    for line in INITIAL.lines() {
        let ((tag, pair, execution, rows, _, j, s, _, _), expected): (Source, Option<Expected>) =
            serde_json::from_str(line).unwrap();
        let mut home =
            HomeNodeState::new([Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet][tag]);
        for (k, v) in rows {
            home.signers.insert(address(&k), address(&v));
        }
        let mut schedule = ReplaySchedule::default();
        let stakes: Vec<_> = s.into_iter().map(|(r, v)| (r, v.map(stake))).collect();
        let view = NvExecutionSnapshot {
            jailed: &jailed(j),
            stakes: &stakes,
            execution,
            order: Some(&[None, Some(Ipv4Addr::LOCALHOST)]),
            interval_ms: 20,
        };
        count[tag] += 1;
        let Some((ej, es, sb, jb, context, watermark, warnings, extra, fraction)) = expected else {
            assert_eq!(tag, 0);
            assert!(
                std::panic::catch_unwind(|| view.initialize(
                    pair,
                    &home,
                    &mut ReplaySchedule::default()
                ))
                .is_err()
            );
            continue;
        };
        let (live, publisher) = view.initialize(pair, &home, &mut schedule);
        assert_eq!(live.context.pair, context);
        assert_eq!(live.context.quorum_fraction_bits, fraction);
        assert_eq!(live.history.execution, watermark);
        assert_eq!(live.history.warnings.get(), warnings);
        assert_eq!(live.history.base, sb);
        assert_eq!(live.proposers.base, jb);
        assert_eq!(
            live.proposers.extra_members,
            extra.iter().map(|v| address(v)).collect()
        );
        assert_eq!(publisher.jailed_through, ej.last().map_or(0, |row| row.0));
        assert_eq!(publisher.stakes_through, es.last().map_or(0, |row| row.0));
        assert_eq!(live.proposers.jailed, jailed(ej).into_iter().collect());
        assert_eq!(
            live.history.rounds,
            Rounds::tree(es.into_iter().map(|(r, v)| (r, stake(v))))
        );
        assert_eq!(schedule.order, [None, Some(Ipv4Addr::LOCALHOST)]);
        assert_eq!(schedule.interval_ms, 20);
    }
    assert_eq!(count, [1, 40, 40, 56]);

    // The additional tag-3 lookup must remain local to execution initialization.
    let mut home = HomeNodeState::new(Chain::Mainnet);
    home.signers
        .insert(address("66be52ec79f829cc88e5778a255e2cb9492798fd"), [7; 20]);
    let state = ProfiledRwLock::new("test", home);
    assert!(HomeNodeCheck::prepare(&state, Some([7; 20]), Some(Ipv4Addr::LOCALHOST)).is_some());
}

#[test]
fn stake_snapshot_projection_matches_both_halves_of_the_target_set() {
    use super::StakeMap;
    use node_runtime::{Chain, home_node::HomeNodeState, peer_sync::NvStakeSnapshot};
    type Weights = Vec<(String, u64)>;
    type Source = (
        usize,
        Option<u64>,
        u64,
        Weights,
        Vec<(String, String)>,
        Vec<(String, String, u64)>,
        Vec<String>,
        Option<u64>,
        Option<u64>,
    );
    const STAKES: &str = include_str!(
        "../../../../research/work-items/RE-012-node115-gossip-stake-projection/cases.jsonl"
    );
    let mut counts = [0; 3];
    for (i, line) in STAKES.lines().enumerate() {
        let ((tag, limit, minimum, weights, entries, delegated, validators, _, _), expected): (
            Source,
            Option<(Weights, Vec<String>)>,
        ) = serde_json::from_str(line).unwrap();
        let mut home =
            HomeNodeState::new([Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet][tag]);
        for (k, v) in entries {
            home.signers.insert(address(&k), address(&v));
        }
        let amounts = delegated
            .into_iter()
            .filter(|(k, v, _)| k == v)
            .map(|(k, _, w)| (address(&k), w))
            .collect();
        let snapshot = NvStakeSnapshot {
            limit,
            weights: weights.into_iter().map(|(k, w)| (address(&k), w)).collect(),
            validators: validators.iter().map(|k| address(k)).collect(),
        };
        let Some((weights, members)) = expected else {
            assert_eq!(tag, 0);
            assert!(
                std::panic::catch_unwind(|| snapshot.project(&home, minimum, &amounts)).is_err()
            );
            counts[0] += 1;
            continue;
        };
        let actual = snapshot.project(&home, minimum, &amounts);
        assert_eq!(
            snapshot.history_value(&home, minimum, &amounts).as_ref(),
            (!snapshot.weights.is_empty()).then_some(&actual)
        );
        assert_eq!(actual.validator_count, members.len() as u64);
        assert_eq!(
            actual.validators,
            members.iter().map(|k| address(k)).collect(),
            "members {i}"
        );
        let rows: Vec<_> = match actual.stakes {
            StakeMap::Tree(tree) => {
                assert!(tree.len() > 64);
                counts[1] += 1;
                tree.into_iter().collect()
            }
            StakeMap::Ring { rows, head, len } => {
                assert!(len <= 64);
                assert_eq!(head, 0);
                counts[2] += 1;
                rows[..len].iter().map(|r| (r.key, r.weight)).collect()
            }
        };
        let expected: Vec<_> = weights.iter().map(|(k, w)| (address(k), *w)).collect();
        assert_eq!(rows, expected, "weights {i}");
    }
    assert_eq!(counts, [1, 26, 306]);
}
