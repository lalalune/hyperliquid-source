// SPDX-License-Identifier: MIT
//! Drives the JSON readers of the chain state records that own a signature tracker.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use p05_json::{bridge::*, votes::VoteGlobalAction, *};
use std::hint::black_box;
#[cfg(feature = "second")]
use tracker::VoteTracker;
#[cfg(feature = "second")]
mod tracker;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// The vote on one global action, ordered by an opaque rank: only the layout and the drop matter here.
#[derive(serde::Deserialize)]
struct GlobalVote(VoteGlobalAction);
impl GlobalVote {
    fn rank(&self) -> u64 { black_box(std::ptr::from_ref(&self.0).addr() as u64) }
}
impl PartialEq for GlobalVote { fn eq(&self, o: &Self) -> bool { self.rank() == o.rank() } }
impl Eq for GlobalVote {}
impl PartialOrd for GlobalVote { fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(o)) } }
impl Ord for GlobalVote { fn cmp(&self, o: &Self) -> std::cmp::Ordering { self.rank().cmp(&o.rank()) } }

/// The bridge record of the p05 harness with the tracker of this one.
#[derive(serde::Deserialize)]
struct Bridge {
    eth_id_to_deposit_votes: VoteTracker<HardQuorum, EthEventId, UserUsd, Validator, CValidator, ()>, finished_deposits_data: L1Map<EthEventId, FinishedDeposit>,
    #[serde(default)] dvp: std::collections::VecDeque<(Time, EthEventId)>, #[serde(default = "missing::ten_seconds")] dvpd: Duration,
    #[serde(default)] dvs: L1Map<CValidator, DepositStats>, #[serde(default)] lfd: Option<Time>,
    withdrawal_signatures: SigTracker<ColdHardQuorumPolicy, UserNonce, Hash32, Validator, NoVoter, Signature>,
    withdrawal_finalized_votes: VoteTracker<ColdHardQuorumPolicy, UserNonce, Hash32, Validator, NoVoter, ()>,
    finished_withdrawal_to_time: L1Map<UserNonce, Time>,
    validator_set_signatures: SigTracker<ColdHardQuorumPolicy, u64, (), Validator, NoVoter, Signature>,
    validator_set_finalized_votes: VoteTracker<ColdHardQuorumPolicy, u64, (), Validator, NoVoter, ()>,
    bal: UsdcNtl, #[serde(default)] last_pruned_deposit_block_number: u64, #[serde(default)] oaw: bool, r: BridgeReserve,
}
#[derive(serde::Deserialize)]
struct ActionTracker { eti: Time, vtr: VoteTracker<HardQuorum, (), (), CValidator, CValidator, ()>, qre: bool, sta: Standing }

#[derive(serde::Deserialize)]
struct Exchange {
    bridge: Bridge,
    staking: CStaking,
    global: VoteTracker<NoopHardQuorumPolicy, (), GlobalVote, Validator, CValidator, ()>,
    action: ActionTracker,
    l1: HashSignatureTracker<L1Hash>,
    abci: HashSignatureTracker<AbciDigest>,
}

#[cfg(feature = "second")]
mod band {
    //! Two users of the I/O error drop next to the readers keep that drop out of line, as in the node's second reader copy.
    use p05_json::{bridge::EthEventId, *};
    use std::{collections::BTreeMap, hint::black_box, io::Error};
    pub type Text = serde_json::Deserializer<serde_json::de::StrRead<'static>>;
    pub trait DropIo {
        fn one<T>(&mut self, e: Error);
        fn two<T>(&mut self, e: [Error; 2]);
    }
    /// Takes a large map apart row by row, as a state transition does.
    #[inline(never)]
    fn rows<K, V>(map: BTreeMap<K, V>) {
        for row in map { black_box(row); }
    }
    /// The map of one tracker and the maps nested in its rows.
    fn tracker<K: Ord, V: Ord, A: Ord, B: Ord, S>() {
        black_box((rows::<K, UniqueKeyState<V, A, B, S>> as fn(_), rows::<V, ValueState<A, B, S>> as fn(_), rows::<A, S> as fn(_), rows::<B, S> as fn(_)));
    }
    pub fn trackers() {
        tracker::<EthEventId, UserUsd, Validator, CValidator, ()>();
        tracker::<UserNonce, Hash32, Validator, NoVoter, Signature>();
        tracker::<UserNonce, Hash32, Validator, NoVoter, ()>();
        tracker::<u64, (), Validator, NoVoter, Signature>();
        tracker::<u64, (), Validator, NoVoter, ()>();
        tracker::<(), (), CValidator, CValidator, ()>();
    }
    impl DropIo for Text {
        #[inline(never)]
        fn one<T>(&mut self, e: Error) { black_box(size_of::<T>()); drop(e) }
        #[inline(never)]
        fn two<T>(&mut self, e: [Error; 2]) { black_box(size_of::<T>()); drop(e) }
    }
}

fn main() {
    #[cfg(feature = "second")]
    black_box((<band::Text as band::DropIo>::one::<u8> as fn(_, _), <band::Text as band::DropIo>::two::<u8> as fn(_, _)));
    #[cfg(feature = "second")]
    band::trackers();
    let text = std::env::args().nth(1).unwrap_or_default();
    let _ = black_box(serde_json::from_str::<Exchange>(&text));
}
