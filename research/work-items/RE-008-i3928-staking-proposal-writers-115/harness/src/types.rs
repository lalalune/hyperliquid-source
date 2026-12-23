//! Staking records as their #115 serializers write them.
//!
//! Field names, field order and field offsets are read from the target's writers. Field types are
//! the ones its writers call. `Wei` is a newtype: a plain `u64` field loads its value earlier.
use crate::l1_map::L1Map;
use serde::{Serialize, Serializer};
use std::{collections::BTreeSet, fmt, net::Ipv4Addr, num::NonZeroI32};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H160(pub [u8; 20]);
impl Serialize for H160 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut text = [0u8; 42];
        s.serialize_str(hex_writer::to_hex_raw(&mut text, &self.0, false))
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Address(pub H160);
#[derive(Serialize)]
pub struct Wei(pub u64);

/// Stand-in for chrono's type: 12 bytes, written through `Display`.
pub struct NaiveDateTime {
    pub date: NonZeroI32,
    pub secs: u32,
    pub frac: u32,
}
impl fmt::Display for NaiveDateTime {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{} {}.{}", self.date, self.secs, self.frac)
    }
}
impl Serialize for NaiveDateTime {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}
#[derive(Serialize)]
pub struct Time(pub NaiveDateTime);
#[derive(Serialize)]
#[serde(rename = "Time")]
pub struct ChronoTime(pub chrono::NaiveDateTime);

#[derive(Serialize)]
pub struct Stake {
    pub e: Wei,
    pub t: Wei,
}
#[derive(Serialize)]
#[repr(C)]
pub struct CValidatorStakes {
    pub max_n_validators: Option<u64>,
    pub validator_to_stake: L1Map<Address, Stake>,
    pub hv: BTreeSet<Address>,
}

#[derive(Serialize)]
pub struct Delegation {
    pub c: Wei,
    pub m: Wei,
    pub e: Wei,
}
#[derive(Serialize)]
pub struct CValidatorTotalDelegated {
    pub total_delegated: Wei,
    pub delegator_to_epoch_delegation: L1Map<Address, Delegation>,
}

#[derive(Serialize)]
#[repr(C)]
pub struct L1VoteStakes {
    pub vas: L1Map<Address, u64>,
    pub qsf: f64,
}

#[derive(Serialize)]
pub struct Withdrawal {
    pub user: Address,
    pub wei: Wei,
}
#[derive(Serialize)]
#[repr(C)]
pub struct WeiNonce {
    pub wei: Wei,
    pub n: u64,
}
/// The 16-byte queue key is not recovered; only its size is used here.
#[derive(Serialize)]
pub struct QueueKey(pub u64, pub u64);
#[derive(Serialize)]
#[repr(C)]
pub struct PendingWithdrawals {
    pub queue: L1Map<QueueKey, Vec<Withdrawal>>,
    pub user_to_total_withdrawal: L1Map<Address, WeiNonce>,
}

#[derive(Serialize)]
pub enum NodeIp {
    Ip(Ipv4Addr),
}
#[derive(Serialize)]
pub struct ValidatorProfile {
    pub node_ip: NodeIp,
    pub name: String,
    pub description: String,
    pub delegations_disabled: bool,
    pub commission_bps: u64,
    pub signer: Address,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Choice {
    Yes,
    No,
    Abstain,
}
#[derive(Serialize)]
pub struct VoteChoiceWeight {
    pub choice: Choice,
    pub weight: Wei,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum GovCategory {
    Accelerated,
    Constitutional,
    Ecosystem,
    Electoral,
}
/// A second user of the vote map writer.
#[derive(Serialize)]
pub struct VotesOnly {
    pub votes: L1Map<Address, VoteChoiceWeight>,
}
/// Supplies three matched field writers. Its own writer is not matched by this packet.
#[derive(Serialize)]
pub struct Proposal {
    pub title: String,
    pub description: String,
    pub end: ChronoTime,
    pub votes: L1Map<Address, VoteChoiceWeight>,
    pub proposer: primitive_types::H160,
    pub quorum: u64,
    pub category: GovCategory,
}

fn no_weight(value: &u64) -> bool {
    *value == 0
}
fn no_count(value: &u32) -> bool {
    *value == 0
}
/// A record with the keys `b` and `l`, each left out when zero. Its name is not recovered.
#[derive(Serialize)]
pub struct SparseBl {
    #[serde(skip_serializing_if = "no_weight")]
    pub b: u64,
    #[serde(skip_serializing_if = "no_count")]
    pub l: u32,
}
/// A record with the keys `s` and `n`, written below the order-book record with keys f, l, p, q, z, s.
#[derive(Serialize)]
pub struct PairSn {
    pub s: Wei,
    pub n: u64,
}
