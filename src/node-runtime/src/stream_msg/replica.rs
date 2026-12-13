//! Typed replica writer at #115 0x4e09ab0. The producer at 0x5a6ef3b
//! hands it a single record before sharing its buffer with subscribers.

use super::{Date, SharedStreamMsg, Time};
use dex_registry::{date_time_display, format_address_hex};
use net_utils::Hardfork;
use serde::{Serialize, Serializer};

/// The ordered fields at 0x4d6d890. Bundles and responses supply their own
/// serialization, including any nested named maps.
#[derive(Serialize)]
pub struct ReplicaMessage<Bundle, Responses> {
    pub abci_block: ReplicaBlock<Bundle>,
    pub resps: Option<Responses>,
    pub height: u64,
}

#[derive(Serialize)]
pub struct ReplicaBlock<Bundle> {
    #[serde(serialize_with = "serialize_time")]
    pub time: (Date, Time),
    pub signed_action_bundles: Vec<Bundle>,
    pub round: u64,
    pub parent_round: u64,
    #[serde(with = "ReplicaHardfork")]
    pub hardfork: Hardfork,
    #[serde(serialize_with = "serialize_proposer")]
    pub proposer: [u8; 20],
}

#[derive(Serialize)]
#[serde(remote = "Hardfork")]
struct ReplicaHardfork {
    version: u64,
    round: u64,
}

pub(super) fn timestamp(date: Date, time: Time) -> String {
    let date = date_time_display::render_date(date);
    let time = date_time_display::render_time(time);
    format!("{}T{}", date.as_str(), time.as_str())
}

fn serialize_time<S: Serializer>(time: &(Date, Time), out: S) -> Result<S::Ok, S::Error> {
    out.serialize_str(&timestamp(time.0, time.1))
}

fn serialize_proposer<S: Serializer>(addr: &[u8; 20], out: S) -> Result<S::Ok, S::Error> {
    out.serialize_str(&format_address_hex(addr))
}

impl SharedStreamMsg {
    /// Encode a typed replica record once for all stream subscribers.
    /// For already encoded nested values use [Self::from_replica_record].
    ///
    /// # Panics
    /// The writer unwraps serialization failures at `stream_msg.rs:43:48`.
    #[inline(never)]
    pub fn encode_replica<B: Serialize, R: Serialize>(record: &ReplicaMessage<B, R>) -> Self {
        Self::from_bytes(rmp_serde::to_vec_named(record).unwrap())
    }
}
