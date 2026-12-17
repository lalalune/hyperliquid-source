//! Reuse the captured decisions of the static #115 relay traversal.
use std::net::Ipv4Addr;

use chrono::{NaiveDate, NaiveDateTime};
use node_runtime::{
    connections::{ReplayConnections, ReplayEncodeError, ReplaySchedule},
    gossip_rpc::wire::{Attachment, ReplayPayload, decode_replay_payload_prefix},
    net_utils::gossip::BroadcastGroup,
};
use serde::Deserialize;

#[path = "gossip_relay/subscribers.rs"]
mod subscribers;

const CASES: &str = include_str!(
    "../../../research/work-items/RE-012-node115-gossip-connection-updates/cases.jsonl"
);
const BODIES: &str =
    include_str!("../../../research/work-items/RE-012-node115-gossip-nv-session/bodies.tsv");

#[derive(Deserialize, Clone, Copy)]
struct Stamp(i32, u32, u32, u32);

impl Stamp {
    fn time(self) -> NaiveDateTime {
        let Stamp(year, ordinal, secs, ns) = self;
        NaiveDate::from_yo_opt(year, ordinal)
            .unwrap()
            .and_hms_nano_opt(secs / 3600, secs / 60 % 60, secs % 60, ns)
            .unwrap()
    }
}

#[derive(Deserialize)]
struct Phase {
    sample: Stamp,
    active: bool,
    local: Option<u32>,
    order: Vec<Option<u32>>,
    ranks: Vec<(u32, u64)>,
    ms: u64,
    draws: Vec<u32>,
    attempts: Vec<u64>,
    sent: Vec<(u64, u8, Stamp)>,
    removed: Vec<u64>,
}

impl Phase {
    fn config(&self) -> ReplaySchedule {
        ReplaySchedule {
            local_ip: self.local.map(Ipv4Addr::from),
            order: self.order.iter().map(|ip| ip.map(Ipv4Addr::from)).collect(),
            interval_ms: self.ms,
            override_active: self.active,
            overrides: self
                .ranks
                .iter()
                .map(|&(ip, rank)| (ip.into(), rank))
                .collect(),
        }
    }
}

#[derive(Deserialize)]
struct Message(Option<String>, Vec<String>, u8, Vec<u64>, Vec<Phase>);
#[derive(Deserialize)]
struct Scenario(Vec<(u64, u32, u8, usize)>, Vec<Message>, Vec<u64>);

fn bytes(raw: &str) -> Vec<u8> {
    (0..raw.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
        .collect()
}

fn block(keys: &[String], kind: u8) -> ReplayPayload {
    let template = bytes(BODIES.lines().next().unwrap());
    let ReplayPayload::Block { mut block, .. } =
        decode_replay_payload_prefix(&template, 10_000_000)
            .result
            .unwrap()
    else {
        panic!()
    };
    block.header.hashes = keys.iter().map(|h| bytes(h).try_into().unwrap()).collect();
    let attachments = match kind {
        0 => None,
        1 => Some(vec![]),
        2 => Some(vec![Attachment {
            hash: [21; 32],
            bytes: vec![37; 251],
        }]),
        _ => unreachable!(),
    };
    ReplayPayload::Block { block, attachments }
}

#[test]
fn native_order_and_due_times_survive_wire_encoding_and_per_peer_cache_updates() {
    let mut totals = [0usize; 5];
    for line in CASES.lines() {
        let Scenario(peers, inputs, live) = serde_json::from_str(line).unwrap();
        totals[0] += 1;
        let mut relay = ReplayConnections::default();
        for &(id, ip, mode, limit) in &peers {
            let group = if mode == 0 {
                BroadcastGroup::Default
            } else {
                BroadcastGroup::SplitClientBlocks
            };
            relay.register(id, ip.into(), group, limit);
        }
        for Message(tx, keys, kind, closed, phases) in inputs {
            totals[1] += 1;
            let payload = tx.map_or_else(|| block(&keys, kind), |s| ReplayPayload::Tx(bytes(&s)));
            let mut draws = phases.iter().flat_map(|p| p.draws.iter().copied());
            let mut times = phases.iter();
            let mut settings = phases.iter();
            let mut attempts = Vec::new();
            let mut out = Vec::new();
            relay
                .relay(
                    &payload,
                    || times.next().unwrap().sample.time(),
                    || settings.next().unwrap().config(),
                    || draws.next().unwrap(),
                    |id, entry| {
                        attempts.push(id);
                        if closed.contains(&id) {
                            return false;
                        }
                        out.push((id, entry));
                        true
                    },
                )
                .unwrap();
            assert!(times.next().is_none() && settings.next().is_none() && draws.next().is_none());
            assert!(
                attempts
                    .iter()
                    .copied()
                    .eq(phases.iter().flat_map(|p| p.attempts.iter().copied()))
            );
            totals[2] += attempts.len();
            let mut sent = out.iter();
            for phase in &phases {
                for &(expected, tag, due) in &phase.sent {
                    let (id, (actual, wire)) = sent.next().unwrap();
                    assert_eq!(*id, expected);
                    assert_eq!(*actual, due.time());
                    let decoded = decode_replay_payload_prefix(wire.as_bytes(), 10_000_000);
                    assert!(decoded.remaining.is_empty());
                    let expected = if tag == 1 {
                        totals[3] += 1;
                        block(&keys, 0)
                    } else {
                        payload.clone()
                    };
                    assert_eq!(decoded.result.unwrap(), expected);
                    assert_eq!(
                        wire.strong_count(),
                        phase.sent.iter().filter(|row| row.1 == tag).count()
                    );
                }
                for &id in &phase.removed {
                    totals[4] += 1;
                    assert!(!relay.remove(id));
                }
            }
            assert!(sent.next().is_none());
        }
        for (id, _, _, _) in peers {
            assert_eq!(relay.remove(id), live.contains(&id));
        }
    }
    assert_eq!(totals, [32, 512, 1879, 329, 77]);
}

#[test]
fn invalid_timestamp_never_reaches_a_sender() {
    let mut relay = ReplayConnections::default();
    relay.register(9, Ipv4Addr::LOCALHOST, BroadcastGroup::Default, 1);
    let mut input = block(&[], 2);
    if let ReplayPayload::Block { block, .. } = &mut input {
        block.header.timestamp.second_of_day = 86_400;
    }
    assert_eq!(
        relay.relay(
            &input,
            || NaiveDateTime::MIN,
            || panic!(),
            || panic!(),
            |_, _| panic!()
        ),
        Err(ReplayEncodeError::InvalidTimestamp)
    );
    assert!(relay.remove(9));
}
