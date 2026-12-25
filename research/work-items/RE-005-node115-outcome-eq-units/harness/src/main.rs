//! Derived equality of outcome deployment operations, instantiated in several codegen units of one crate.
#![allow(dead_code, non_camel_case_types, non_snake_case)]
/// Keeps a module above rustc's minimum unit size, so that the partitioner does not merge it with a neighbour.
macro_rules! filler { ($n:ident) => { #[inline(never)] pub fn $n(mut x: [u64; 8]) -> [u64; 8] { crate::steps!(x); x } }; }
macro_rules! steps { ($x:ident) => { crate::steps!(@ $x 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60) }; (@ $x:ident $($i:literal)*) => { $( $x[$i % 8] = std::hint::black_box($x[($i + 3) % 8].wrapping_mul($i).rotate_left($i) ^ $x[($i + 5) % 8].wrapping_add($i)); $x[($i + 1) % 8] = std::hint::black_box($x[($i + 2) % 8].wrapping_mul($i).rotate_left($i) ^ $x[($i + 4) % 8].wrapping_add($i)); $x[($i + 6) % 8] = std::hint::black_box($x[($i + 2) % 8].wrapping_mul($i).rotate_left($i) ^ $x[($i + 1) % 8].wrapping_add($i)); )* }; }
/// Two users of the comparison, as the vote comparisons of the node: a call and a function pointer.
macro_rules! user { ($n:ident) => { #[inline(never)] pub fn $n(a: &crate::action::OutcomeDeployOperation, b: &crate::action::OutcomeDeployOperation) -> bool { std::hint::black_box(<crate::action::OutcomeDeployOperation as PartialEq>::eq as *const ()); a == b } }; }
pub(crate) use {filler, steps, user};
mod action;
mod l1_map;
mod names;
mod other;
mod sub;
mod text;

use action::{OutcomeDeployOperation, VoteGlobalAction};
use std::hint::black_box;

/// Keep the comparisons that the node also contains.
fn main() {
    black_box(<VoteGlobalAction as Ord>::cmp as *const ());
    black_box(<VoteGlobalAction as PartialEq>::eq as *const ());
    black_box(<VoteGlobalAction as PartialOrd>::partial_cmp as *const ());
    black_box(<OutcomeDeployOperation as Ord>::cmp as *const ());
    black_box([other::user as *const (), sub::user as *const ()]);
    #[cfg(not(feature = "names-unit"))]
    black_box([action::user as *const (), action::vote_user as *const ()]);
    #[cfg(feature = "names-unit")]
    black_box(names::user as *const ());
    black_box([other::filler as *const (), sub::filler as *const (), text::filler as *const (), names::filler as *const (), l1_map::filler as *const ()]);
}
