//! Derived ordering of the governance vote and outcome deployment actions.
#![allow(dead_code, non_camel_case_types, non_snake_case)]
mod action;
mod l1_map;

use action::{OutcomeDeployOperation, VoteGlobalAction};
use std::hint::black_box;

/// Keep the comparisons that the node also contains.
pub fn keep() {
    black_box(core::ptr::drop_in_place::<VoteGlobalAction> as *const ());
    black_box(core::mem::size_of::<VoteGlobalAction>());
    black_box(<VoteGlobalAction as Ord>::cmp as *const ());
    black_box(<VoteGlobalAction as PartialEq>::eq as *const ());
    black_box(<VoteGlobalAction as PartialOrd>::partial_cmp as *const ());
    black_box(<OutcomeDeployOperation as Ord>::cmp as *const ());
}
