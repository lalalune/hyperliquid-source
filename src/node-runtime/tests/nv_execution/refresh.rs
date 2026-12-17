use super::{Address, Ip, Rows, Snapshot, View, address, check, keys, rows, stake};
use chrono::{NaiveDate, NaiveDateTime, TimeDelta};
use net_utils::rw_lock::{ProfiledRwLock, ReadSite};
use node_runtime::{
    Chain,
    connections::ReplaySchedule,
    home_node::HomeNodeState,
    peer_sync::{
        ComputedIps, ExecutionProjection, NvExecutionPublisher, NvExecutionSnapshot, PeerIpSource,
        PeerRefresh, PeerRefreshIo,
    },
};
use node115_base::l1_map::L1Map;
use std::collections::BTreeMap;

type Rules = Vec<(Ip, u8)>;
type Call = (
    usize,
    i64,
    Vec<(String, String, Ip)>,
    Option<usize>,
    Snapshot,
    Vec<u64>,
    Vec<u64>,
    Option<Rules>,
    bool,
);
type Plan = (Option<String>, Vec<(Ip, Ip)>, Rules, Vec<Call>);
type Outcome = (
    Vec<String>,
    Option<i64>,
    Option<u8>,
    Vec<Ip>,
    Vec<u8>,
    Option<Rows>,
    View,
    u64,
    u8,
);
const CASES: &str =
    include_str!("../../../../research/work-items/RE-012-node115-gossip-ip-refresh/cases.jsonl");

fn rules(rows: Rules) -> L1Map<Ip, bool> {
    let mut map = L1Map::new();
    for (ip, v) in rows {
        map.insert(ip, v == 1);
    }
    map
}

struct Clock {
    time: NaiveDateTime,
    reload: Option<Rules>,
    checked: bool,
    read: bool,
    missing: Option<Vec<(Address, Ip)>>,
}

impl PeerRefreshIo for Clock {
    fn now(&mut self) -> NaiveDateTime {
        assert!(!self.read);
        self.read = true;
        self.time
    }

    fn maybe_reload(&mut self, allowed: &mut L1Map<Ip, bool>) {
        assert!(self.read && !self.checked);
        self.checked = true;
        if let Some(next) = self.reload.take() {
            *allowed = rules(next);
        }
    }

    fn missing(&mut self, entries: Vec<(Address, Ip)>) {
        assert!(self.checked);
        assert!(self.missing.replace(entries).is_none());
    }
}

#[test]
fn post_apply_checks_and_writes_match_the_target_before_send() {
    let start = NaiveDate::from_ymd_opt(2026, 1, 1)
        .unwrap()
        .and_hms_opt(0, 0, 0)
        .unwrap();
    let mut totals = [0; 5];
    for line in CASES.lines() {
        let ((local, pairs, initial, calls), out): (Plan, Vec<Outcome>) =
            serde_json::from_str(line).unwrap();
        let view = ProfiledRwLock::new("view", ComputedIps::default());
        let firewall = ProfiledRwLock::new("firewall", rules(initial));
        let publisher = NvExecutionPublisher {
            jailed_through: 88,
            stakes_through: 89,
        };
        let mut worker = PeerRefresh::new(publisher, &view, &firewall, &pairs);
        let mut schedule = ReplaySchedule::default();
        let mut last = None;
        assert_eq!(calls.len(), out.len());
        for (i, (call, result)) in calls.into_iter().zip(out).enumerate() {
            let (tag, ns, entries, _, current, excluded, other, load, closed) = call;
            let (events, stamp, due, query, decisions, report, expected, execution, count) = result;
            let mut home = HomeNodeState::new(
                [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet][tag],
            );
            let mut ip_by_key = BTreeMap::new();
            for (k, v, ip) in entries {
                home.signers.insert(address(&k), address(&v));
                ip_by_key.insert(address(&k), ip);
            }
            let mut clock = Clock {
                time: start + TimeDelta::nanoseconds(ns),
                reload: load,
                checked: false,
                read: false,
                missing: None,
            };
            let projection = ExecutionProjection {
                local: local.as_deref().map(address),
                candidates: &[],
                home: &home,
                excluded: &keys(excluded),
                additional: &keys(other),
                state_word: 0,
                state_flag: 0,
            };
            let source = PeerIpSource {
                ip_by_key: &ip_by_key,
                current: &stake(current),
                history: &[],
                minimum: 0,
                self_delegations: &BTreeMap::new(),
            };
            let state = NvExecutionSnapshot {
                jailed: &[],
                stakes: &[],
                execution: i as u64,
                order: None,
                interval_ms: 0,
            };
            schedule.interval_ms = 99;
            let has = |s| events.iter().any(|e| e == s);
            assert_eq!(query.len(), decisions.len());
            let view_reads = view.read_count() + u64::from(has("map"));
            let view_writes = view.write_count() + u64::from(has("replace"));
            let fw_reads = firewall.read_count() + query.len() as u64;
            let fw_writes = firewall.write_count() + u64::from(has("reload"));
            let mut sent = false;
            let ok = worker.publish(
                state,
                projection,
                &mut schedule,
                source,
                &mut clock,
                |msg| {
                    assert_eq!(msg.update.execution, execution);
                    assert_eq!(msg.keyed.is_some(), local.is_some());
                    assert_eq!(
                        (firewall.read_count(), firewall.write_count()),
                        (fw_reads, fw_writes)
                    );
                    assert_eq!(
                        (view.read_count(), view.write_count()),
                        (view_reads, view_writes)
                    );
                    view.compute_read(ReadSite::Named("send"), |v| check(v, expected));
                    sent = true;
                    !closed
                },
            );
            assert!(sent);
            assert_eq!(ok, count == 1);
            assert_eq!(schedule.interval_ms, 0);
            assert_eq!(
                (
                    worker.publisher.jailed_through,
                    worker.publisher.stakes_through
                ),
                (88, 89)
            );
            assert_eq!(clock.read, has("now"));
            assert_eq!(clock.checked, has("reload"));
            assert_eq!(clock.read.then_some(u8::from(clock.checked)), due);
            assert_eq!(clock.missing, report.map(rows));
            if clock.checked {
                last = Some(ns);
            }
            assert_eq!(last, stamp);
            totals[0] += 1;
            totals[1] += query.len();
            totals[2] += usize::from(has("replace"));
            totals[3] += usize::from(clock.checked);
            totals[4] += usize::from(!ok);
        }
    }
    assert_eq!(totals, [300, 3924, 204, 80, 147]);
}

#[test]
fn peer_map_equality_uses_logical_order_across_the_ring_seam() {
    for n in [1u8, 2, 5, 11] {
        let items: BTreeMap<_, _> = (0..n)
            .map(|i| {
                let mut k = [0; 20];
                k[19] = i;
                (k, Ip::new(192, 0, 2, i + 1))
            })
            .collect();
        let mut ring = ComputedIps::default();
        for (&k, &ip) in &items {
            ring.by_signer.insert(k, ip);
        }
        let tree = ComputedIps {
            by_signer: L1Map::Large(items),
            ..Default::default()
        };
        let L1Map::Small(v) = &mut ring.by_signer else {
            unreachable!()
        };
        let last = *v.back().unwrap();
        for _ in 0..n {
            let item = v.pop_back().unwrap();
            v.push_front(item);
        }
        assert_eq!(tree, ring);
        ring.by_signer.insert(last.0, Ip::new(192, 0, 2, n ^ 1));
        assert_ne!(tree, ring);
        ring.by_signer.remove(&last.0);
        let mut k = last.0;
        k[0] ^= 1;
        ring.by_signer.insert(k, last.1);
        assert_ne!(tree, ring);
    }
}
