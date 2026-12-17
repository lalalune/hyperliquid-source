//! Derived ordering of the governance vote and outcome deployment actions.
#![allow(dead_code, non_camel_case_types, non_snake_case)]
mod action;
mod l1_map;

use action::{OutcomeDeployOperation, VoteGlobalAction};
use std::hint::black_box;

/// Keep the comparisons that the node also contains.
pub fn slice_eq(a: &[action::TemplateInstance], b: &[action::TemplateInstance]) -> bool { a == b }
pub fn map_eq(a: &action::TemplateInstance, b: &action::TemplateInstance) -> bool { a.keyword_to_value == b.keyword_to_value }
pub fn keep() {
    black_box(map_eq as *const ());
    black_box(slice_eq as *const ());
    black_box(<VoteGlobalAction as Ord>::cmp as *const ());
    black_box(<VoteGlobalAction as PartialEq>::eq as *const ());
    black_box(<VoteGlobalAction as PartialOrd>::partial_cmp as *const ());
    black_box(<OutcomeDeployOperation as Ord>::cmp as *const ());
    black_box(<OutcomeDeployOperation as PartialEq>::eq as *const ());
}
