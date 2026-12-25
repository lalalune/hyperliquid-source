//! The vote and outcome actions of RE-001-node115-alt-vote-ordering (its src/lib.rs with the modules made public).
#![allow(dead_code, non_camel_case_types, non_snake_case)]
#[path = "../../../../RE-001-node115-alt-vote-ordering/src/action.rs"]
pub mod action;
#[path = "../../../../RE-001-node115-alt-vote-ordering/src/l1_map.rs"]
pub mod l1_map;

pub use action::{OutcomeDeployOperation, VoteGlobalAction};
use std::hint::black_box;

/// Keep the comparisons that the node also contains.
pub fn keep() {
    black_box(<VoteGlobalAction as Ord>::cmp as *const ());
    black_box(<VoteGlobalAction as PartialEq>::eq as *const ());
    black_box(<VoteGlobalAction as PartialOrd>::partial_cmp as *const ());
    black_box(<OutcomeDeployOperation as Ord>::cmp as *const ());
}
