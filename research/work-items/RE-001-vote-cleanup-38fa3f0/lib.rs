#![allow(dead_code)]
#[path = "../../../research/work-items/RE-001-node115-alt-vote-ordering/src/l1_map.rs"]
pub mod l1_map;
#[path = "action.rs"]
pub mod action;

use action::{DecimalString, Unvalidated, ValidatorL1VoteAction, VoteGlobalAction};
use std::ptr::drop_in_place;

#[unsafe(no_mangle)]
pub static VOTE: unsafe fn(*mut VoteGlobalAction) = drop_in_place;

// The validator action also has a direct destructor. Keep the optional
// decimal consumer separate to expose the nested cleanup path.
#[inline(never)]
pub fn extra() {
    std::hint::black_box(drop_in_place::<ValidatorL1VoteAction> as unsafe fn(*mut _));
    std::hint::black_box(drop_in_place::<Option<Unvalidated<DecimalString>>> as unsafe fn(*mut _));
}
