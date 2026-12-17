//! Node #115 0x5a63100. Outgoing client block and transaction callbacks
//! after the producer's parent check, up to the timestamped queue.

use std::{collections::BTreeMap, net::Ipv4Addr};

use chrono::{NaiveDateTime, TimeDelta};
use net_utils::gossip::BroadcastGroup;
use node115_abci::hash_signature_tracker::delay_secs_to_nanos;
use node115_nested_certificate_decision::keccak::keccak256;
pub use node115_replay_wire_encoder::ReplayEncodeError;
use node115_replay_wire_encoder::{encode_replay_block, encode_replay_payload};
use node115_rpc_store_fifo::Store;
use serde::Serialize;

use crate::peer_sync::{ConvertedBlock, Fixed};
use crate::{SharedStreamMsg, gossip_rpc::wire::ReplayPayload};

/// Inputs from the current rank configuration and the refreshed override
/// tracker. The tracker flag is the nonzero test at 0x4fbb797. Empty slots
/// in the configured order occupy a rank, but never match an address.
#[derive(Clone, Debug, Default)]
pub struct ReplaySchedule {
    pub local_ip: Option<Ipv4Addr>,
    pub order: Vec<Option<Ipv4Addr>>,
    pub interval_ms: u64,
    pub override_active: bool,
    pub overrides: BTreeMap<Ipv4Addr, u64>,
}

impl ReplaySchedule {
    fn enabled(&self) -> bool {
        self.override_active || (self.local_ip.is_some() && self.order.contains(&self.local_ip))
    }

    fn due(&self, now: NaiveDateTime, ip: Ipv4Addr) -> NaiveDateTime {
        let rank = self.overrides.get(&ip).copied().unwrap_or_else(|| {
            self.order
                .iter()
                .position(|&slot| slot == Some(ip))
                .unwrap_or(self.order.len()) as u64
        });
        // 0x5a63ae4..0x5a63ba3 converts both integers separately. Multiplying
        // them first changes the rounded nanoseconds for large inputs.
        let seconds = (self.interval_ms as f64 * 0.001) * rank as f64;
        let nanos = delay_secs_to_nanos(seconds).expect("finite nonnegative u64 inputs");
        now.checked_add_signed(TimeDelta::nanoseconds(nanos as i64))
            .unwrap_or(NaiveDateTime::MAX)
    }
}

#[derive(Debug)]
struct Peer {
    ip: Ipv4Addr,
    group: BroadcastGroup,
    known: Store<()>,
}

/// Each connection ID has independent transaction history, even for two
/// streams to the same IP. Exclusive access covers sends and deferred removal.
#[derive(Debug, Default)]
pub struct ReplayConnections(BTreeMap<u64, Peer>);

impl ReplayConnections {
    /// Supply the table row and its cache limit at the registration boundary.
    /// A new stream at a reused ID starts with no remembered transactions.
    pub fn register(&mut self, id: u64, ip: Ipv4Addr, group: BroadcastGroup, limit: usize) {
        self.0.insert(
            id,
            Peer {
                ip,
                group,
                known: Store::new(limit),
            },
        );
    }

    pub fn remove(&mut self, id: u64) -> bool {
        self.0.remove(&id).is_some()
    }

    /// #115 0x5a6ef0a. Use the replica subscriber table, separate from
    /// the block and transaction relay. The worker supplies a hash every
    /// eleventh height, independently of the local archive setting.
    pub fn publish_replica<B: Serialize>(
        &mut self,
        block: &ConvertedBlock<B>,
        height: u64,
        fingerprint: Option<[u8; 32]>,
        now: impl FnOnce() -> NaiveDateTime,
        mut draw: impl FnMut() -> u32,
        mut enqueue: impl FnMut(u64, (NaiveDateTime, SharedStreamMsg)) -> bool,
    ) {
        // 0x4d6d450 writes a single-entry map when the hash is present.
        // Borrow the block here. The archive and slow worker still need it.
        #[derive(Serialize)]
        enum Response {
            Hash(Fixed<32>),
        }
        #[derive(Serialize)]
        struct Update<'a, B> {
            abci_block: &'a ConvertedBlock<B>,
            resps: Option<Response>,
            height: u64,
        }
        let sample = now();
        let record = Update {
            abci_block: block,
            resps: fingerprint.map(|hash| Response::Hash(Fixed(hash))),
            height,
        };
        let message = SharedStreamMsg::from_bytes(rmp_serde::to_vec_named(&record).unwrap());
        let mut ids: Vec<_> = self
            .0
            .iter()
            .filter(|(_, peer)| peer.group == BroadcastGroup::Default)
            .map(|(&id, _)| id)
            .collect();
        for span in (2..=ids.len()).rev() {
            ids.swap(span - 1, sample_index(span, &mut draw));
        }
        let due = sample
            .checked_add_signed(TimeDelta::milliseconds(70))
            .unwrap_or(NaiveDateTime::MAX);
        let mut closed = Vec::new();
        for id in ids {
            if !enqueue(id, (due, message.clone())) {
                closed.push(id);
            }
        }
        for id in closed {
            self.remove(id);
        }
    }

    /// Forward an admitted pair. A block runs both callbacks in order.
    /// A transaction runs only the split callback. Sample time and refresh
    /// settings separately for each callback, including an empty group.
    /// Return false from enqueue when that connection's receiver is closed.
    pub fn relay(
        &mut self,
        payload: &ReplayPayload,
        mut now: impl FnMut() -> NaiveDateTime,
        mut refresh: impl FnMut() -> ReplaySchedule,
        mut draw: impl FnMut() -> u32,
        mut enqueue: impl FnMut(u64, (NaiveDateTime, SharedStreamMsg)) -> bool,
    ) -> Result<(), ReplayEncodeError> {
        use BroadcastGroup::{Default, SplitClientBlocks};
        for group in [Default, SplitClientBlocks] {
            if group == Default && matches!(payload, ReplayPayload::Tx(_)) {
                continue;
            }
            let sample = now();
            let full = SharedStreamMsg::from_bytes(encode_replay_payload(payload)?);
            let bare = match payload {
                ReplayPayload::Block { block, .. } => Some(SharedStreamMsg::from_bytes(
                    encode_replay_block(block, None)?,
                )),
                ReplayPayload::Tx(_) => None,
            };
            let schedule = refresh();
            let enabled = schedule.enabled();
            let digest = match payload {
                ReplayPayload::Tx(bytes) => Some(keccak256(bytes)),
                _ => None,
            };

            let mut peers: Vec<_> = self
                .0
                .iter_mut()
                .filter(|(_, peer)| peer.group == group)
                .collect();
            for span in (2..=peers.len()).rev() {
                peers.swap(span - 1, sample_index(span, &mut draw));
            }
            let mut closed = Vec::new();
            for (&id, peer) in peers {
                let owner = match (payload, digest, &bare) {
                    (_, Some(hash), _) => {
                        peer.known.insert(hash, ());
                        &full
                    }
                    (ReplayPayload::Block { block, .. }, _, Some(bare))
                        if group == SplitClientBlocks
                            && block
                                .header
                                .hashes
                                .iter()
                                .all(|hash| peer.known.values().contains_key(hash)) =>
                    {
                        bare
                    }
                    _ => &full,
                };
                let due = if enabled {
                    schedule.due(sample, peer.ip)
                } else {
                    sample
                };
                if !enqueue(id, (due, owner.clone())) {
                    closed.push(id);
                }
            }
            for id in closed {
                self.remove(id);
            }
        }
        Ok(())
    }
}

// 0x5a8a610 uses one word per attempt through u32::MAX rows. The wide
// case consumes the low word first. Reject before taking the high half.
fn sample_index(span: usize, draw: &mut impl FnMut() -> u32) -> usize {
    if let Ok(span) = u32::try_from(span) {
        let zone = (span << span.leading_zeros()) - 1;
        loop {
            let product = u64::from(draw()) * u64::from(span);
            if product as u32 <= zone {
                return (product >> 32) as usize;
            }
        }
    }
    let span = span as u64;
    let zone = (span << span.leading_zeros()) - 1;
    loop {
        let word = u64::from(draw()) | (u64::from(draw()) << 32);
        let product = u128::from(word) * u128::from(span);
        if product as u64 <= zone {
            return (product >> 64) as usize;
        }
    }
}
