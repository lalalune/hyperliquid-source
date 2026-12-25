//! Ring clones of the validator vote maps. The action types are those of RE-005-node115-vote-action-clone-two-units,
//! the records follow the vote tracker of RE-002-node115-vote-tracker-clone-subtree. Compiled, never run.
#![allow(dead_code, unused_macros, unused_imports, non_camel_case_types, non_snake_case)]
extern crate self as base_types;
#[path = "../../RE-001-node115-l1map-sampler/jem.rs"] mod jem;
use std::{collections::{BTreeMap, VecDeque}, hint::black_box, net::Ipv4Addr, num::NonZeroI32};
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct H160(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Address(pub H160);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum NodeIp { Ip(Ipv4Addr) }
/// The action modules end in these two calls, which only the packet they come from needs.
macro_rules! filler { ($n:ident) => {}; }
macro_rules! user { ($n:ident) => {}; }
pub(crate) use {filler, user};
#[path = "../../RE-005-node115-vote-action-clone-two-units/harness/src/action.rs"] mod action;
#[path = "../../RE-005-node115-vote-action-clone-two-units/harness/src/l1_map.rs"] mod l1_map;
#[path = "../../RE-005-node115-vote-action-clone-two-units/harness/src/names.rs"] mod names;
#[path = "../../RE-005-node115-vote-action-clone-two-units/harness/src/sub.rs"] mod sub;
#[path = "../../RE-005-node115-vote-action-clone-two-units/harness/src/text.rs"] mod text;
use action::{ValidatorL1VoteAction, VoteGlobalAction};

/// Ring-or-tree map of the node.
#[derive(Clone)] pub enum Store<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
#[derive(Clone)] pub struct Map<K, V> { store: Store<K, V> }
#[derive(Clone, Copy)] pub struct Time { date: NonZeroI32, secs: u32, nanos: u32 }
#[derive(Clone)] pub struct HardQuorum { q: f64, i: f64 }
#[derive(Clone)] pub enum QuorumStatus<V> { Q(V), N }
#[derive(Clone)] pub struct ValueState<A, B, S> { vks: Map<A, S>, hvs: Map<B, S> }
#[derive(Clone)] pub struct UniqueKeyState<V, A, B, S> { qst: QuorumStatus<V>, vts: Map<V, ValueState<A, B, S>> }
#[derive(Clone)] pub struct VoteTrackerInner<P, K, V, A, B, S> { name: String, hsc: P, i: Map<K, UniqueKeyState<V, A, B, S>> }
#[derive(Clone)] pub struct VoteTracker<P, K, V, A, B, S>(VoteTrackerInner<P, K, V, A, B, S>);
#[derive(Clone)] pub struct Stakes { vas: Map<Address, u64>, qsf: f64 }
#[derive(Clone)] pub struct ActionTracker { eti: Time, vtr: VoteTracker<HardQuorum, (), (), Address, Address, ()>, qre: bool, sta: Stakes }
type Global = Map<(), UniqueKeyState<VoteGlobalAction, Address, Address, ()>>;
type L1 = Map<ValidatorL1VoteAction, ActionTracker>;
fn main() {
    black_box(<Global as Clone>::clone as fn(&Global) -> Global);
    black_box(<L1 as Clone>::clone as fn(&L1) -> L1);
}
