//! Derived `Clone` of the governance vote actions and the collection code it needs.
//! rebuild.py says which functions equal which windows.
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
}
