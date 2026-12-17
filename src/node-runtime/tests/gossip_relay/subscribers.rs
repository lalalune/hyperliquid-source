//! Replica stream delivery from the fast replay worker.
use super::*;
use node_runtime::{
    net_utils::Hardfork,
    peer_sync::{ConvertedBlock, ReplayBundle},
    stream_msg::{Date, Time},
};
use serde::{Serialize, Serializer};
use std::cell::Cell;

const INPUTS: &str = include_str!(
    "../../../../research/work-items/RE-012-node115-gossip-replica-subscribers/subscribers.jsonl"
);

#[derive(Deserialize)]
struct Inputs(Vec<(u64, u8, bool)>, Stamp, Vec<u32>, usize, usize);

#[derive(Deserialize)]
struct Output {
    events: String,
    attempts: Vec<u64>,
    sent: Vec<(u64, Stamp)>,
    removed: Vec<u64>,
    live: Vec<u64>,
    drawn: usize,
}

struct Count<'a>(&'a Cell<usize>);
impl Serialize for Count<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        assert_eq!(self.0.replace(2), 1, "one encoding after sampling");
        s.serialize_unit()
    }
}

#[test]
fn one_buffer_across_subscribers_and_deferred_closed_removal() {
    let mut totals = (0, 0, 0, 0);
    let mut positions = std::collections::BTreeSet::new();
    for line in INPUTS.lines() {
        let (Inputs(peers, sample, draws, head, index), out): (Inputs, Output) =
            serde_json::from_str(line).unwrap();
        positions.insert((head, index));
        let mut table = ReplayConnections::default();
        for &(id, group, _) in &peers {
            let group = if group == 0 {
                BroadcastGroup::Default
            } else {
                BroadcastGroup::SplitClientBlocks
            };
            table.register(id, Ipv4Addr::LOCALHOST, group, 1);
        }
        let events = Cell::new(0);
        let block = ConvertedBlock {
            time: (Date::new(1970, 1).unwrap(), Time::new(0, 0).unwrap()),
            signed_action_bundles: vec![ReplayBundle {
                key: [42; 32],
                bundle: Count(&events),
            }],
            round: 101,
            parent_round: 100,
            hardfork: Hardfork {
                version: 11,
                round: 23,
            },
            proposer: [1; 20],
        };
        let mut kept = Vec::new();
        let mut attempts = Vec::new();
        let mut removed = Vec::new();
        let mut next = 0;
        table.publish_replica(
            &block,
            123,
            None,
            || {
                assert_eq!(events.replace(1), 0);
                sample.time()
            },
            || {
                assert_eq!(events.get(), 2);
                next += 1;
                draws[next - 1]
            },
            |id, (when, message)| {
                assert_eq!(events.get(), 2);
                assert_eq!(message.strong_count(), kept.len() + 2);
                attempts.push(id);
                if peers.iter().find(|p| p.0 == id).unwrap().2 {
                    removed.push(id);
                    return false;
                }
                let (conn, due) = out.sent[kept.len()];
                assert_eq!(id, conn);
                assert_eq!(when, due.time());
                kept.push(message);
                true
            },
        );
        assert_eq!(events.get(), 2);
        assert_eq!(out.events, "NP");
        assert_eq!(attempts, out.attempts);
        assert_eq!(removed, out.removed);
        assert_eq!(next, out.drawn);
        assert_eq!(kept.len(), out.sent.len());
        for message in &kept {
            assert_eq!(message.strong_count(), kept.len());
            assert!(std::ptr::eq(message.as_bytes(), kept[0].as_bytes()));
        }
        let live: Vec<_> = peers
            .iter()
            .filter_map(|&(id, _, _)| table.remove(id).then_some(id))
            .collect();
        assert_eq!(live, out.live);
        totals.0 += 1;
        totals.1 += attempts.len();
        totals.2 += kept.len();
        totals.3 += removed.len();
    }
    assert_eq!(totals, (360, 861, 511, 350));
    assert_eq!(positions.len(), 10);
    assert!(positions.contains(&(5, 31)) && positions.contains(&(6, 32)));
}
