//! Derived `Clone` of the governance vote actions and the collection code it needs.
//! rebuild.py says which functions equal which windows. Copy of RE-001-node115-alt-vote-clones/src/lib.rs with two extra users.
#![allow(dead_code, non_camel_case_types, non_snake_case)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../RE-001-node115-alt-vote-ordering/src/action.rs"]
mod action;
#[path = "../../RE-001-node115-alt-vote-ordering/src/l1_map.rs"]
mod l1_map;

use action::{OutcomeDeployOperation, ValidatorL1VoteAction, VoteGlobalAction};
use std::hint::black_box;

/// Callers. Each type has several, so that its `clone` stays a separate function.
mod call {
    use std::hint::black_box;
    pub fn boxed<T: Clone>(value: &T) -> Box<T> {
        Box::new(value.clone())
    }
    pub fn assign<T: Clone>(value: &T, place: &mut T) {
        black_box(1u8);
        *place = value.clone();
    }
    pub fn list<T: Clone>(values: &Vec<T>) -> Vec<T> {
        values.clone()
    }
    /// Two more users of drop_in_place::<RateCurve> (build device, the only change from
    /// RE-001-node115-alt-vote-clones): with them that drop stays a separate function, so the unwind path of
    /// SetBole::clone tests the Option<RateCurve> niche inline and calls it, as 0x2934390 and 0x5429dc0 do
    /// (both call the 90-byte drop at 0x29326a0).
    pub fn consume<T>(value: T) {
        drop(value)
    }
    pub fn consume_all<T>(values: Vec<T>) {
        drop(values)
    }
}

macro_rules! clones {
    ($($name:ty;)*) => { $(
        black_box(call::boxed::<$name> as *const ());
        black_box(call::assign::<$name> as *const ());
        black_box(call::list::<$name> as *const ());
    )* };
}

pub fn keep() {
    clones! { VoteGlobalAction; ValidatorL1VoteAction; OutcomeDeployOperation; }
    black_box(call::consume::<action::RateCurve> as *const ());
    black_box(call::consume_all::<action::RateCurve> as *const ());
}
