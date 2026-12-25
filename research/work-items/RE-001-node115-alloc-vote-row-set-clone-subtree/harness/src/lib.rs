//! RE-010 #3924 (MIT). Vehicle for node #115 0x5152bb0, the clone of a row (Option<VoteGlobalAction>, L1Map<VoteGlobalAction, P2>),
//! and its callee 0x5230300, BTreeMap clone_subtree of the map form. VoteGlobalAction is the model of
//! RE-001-node115-alt-vote-ordering; P2 is the stand-in pair of maps of RE-010-i3919-exchange-l1map-row-clones; the map
//! wrapper W comes from a second crate (l1/) because its clone inlined across the crate boundary is what the node shows.
#![allow(dead_code, non_camel_case_types, non_snake_case)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "../../../RE-001-node115-alt-vote-ordering/src/action.rs"]
mod action;
#[path = "../../../RE-001-node115-alt-vote-ordering/src/l1_map.rs"]
mod l1_map;
use action::VoteGlobalAction;
use l1_map::L1Map;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::hint::black_box;

#[derive(Clone)]
pub struct P2 { a: L1Map<u64, u64>, b: L1Map<u64, [u64; 3]> }

#[derive(Clone)]
pub struct Row { cur: Option<VoteGlobalAction>, m: W<VoteGlobalAction, P2> }
use l1::W;

mod call {
    use std::hint::black_box;
    pub fn boxed<T: Clone>(value: &T) -> Box<T> { Box::new(value.clone()) }
    pub fn assign<T: Clone>(value: &T, place: &mut T) { black_box(1u8); *place = value.clone(); }
}
#[unsafe(no_mangle)]
pub fn keep() {
    black_box(<BTreeMap<u64, Row> as Clone>::clone as fn(&BTreeMap<u64, Row>) -> BTreeMap<u64, Row>);
    black_box(<BTreeMap<Row, ()> as Clone>::clone as fn(&BTreeMap<Row, ()>) -> BTreeMap<Row, ()>);
    black_box(<Row as Clone>::clone as fn(&Row) -> Row);
    black_box(call::boxed::<VoteGlobalAction> as *const ());
    black_box(call::assign::<VoteGlobalAction> as *const ());
}
