//! Derived clone of outcome deployment operations, instantiated in several codegen units of one crate.
#![allow(dead_code, non_camel_case_types, non_snake_case)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
/// Keeps a module above rustc's minimum unit size, so that the partitioner does not merge it with a neighbour.
macro_rules! filler { ($n:ident) => { #[inline(never)] pub fn $n(mut x: [u64; 8]) -> [u64; 8] { crate::steps!(x); x } }; }
macro_rules! steps { ($x:ident) => { crate::steps!(@ $x 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60) }; (@ $x:ident $($i:literal)*) => { $( $x[$i % 8] = std::hint::black_box($x[($i + 3) % 8].wrapping_mul($i).rotate_left($i) ^ $x[($i + 5) % 8].wrapping_add($i)); $x[($i + 1) % 8] = std::hint::black_box($x[($i + 2) % 8].wrapping_mul($i).rotate_left($i) ^ $x[($i + 4) % 8].wrapping_add($i)); $x[($i + 6) % 8] = std::hint::black_box($x[($i + 2) % 8].wrapping_mul($i).rotate_left($i) ^ $x[($i + 1) % 8].wrapping_add($i)); )* }; }
/// Callers of the clone in the module's own unit. A call from another unit or a function pointer would keep the returned pointer (`mov rax, rbx`).
macro_rules! user { ($n:ident) => {
    #[inline(never)] pub fn $n(a: &crate::action::OutcomeDeployOperation, b: &crate::action::VoteGlobalAction, c: &crate::action::ValidatorL1VoteAction) -> (Box<crate::action::OutcomeDeployOperation>, Box<crate::action::VoteGlobalAction>, Box<crate::action::ValidatorL1VoteAction>) { (Box::new(a.clone()), Box::new(b.clone()), Box::new(c.clone())) }
}; }
pub(crate) use {filler, steps, user};
mod action;
mod l1_map;
mod names;
mod other;
mod sub;
mod text;

use action::{OutcomeDeployOperation, ValidatorL1VoteAction, VoteGlobalAction};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

/// Row types that only fill the unit of `alloc::vec`, so that the partitioner keeps it apart.
#[derive(Clone)]
pub struct Row<const N: usize>(String, [u64; N]);
macro_rules! rows { ($($n:literal)*) => { $( black_box(<Vec<Row<$n>> as Clone>::clone as *const ()); )* }; }

fn main() {
    black_box([other::user as *const (), sub::user as *const (), names::user as *const (), action::user as *const (), text::user as *const (), l1_map::user as *const ()]);
    black_box([other::filler as *const (), sub::filler as *const (), text::filler as *const (), names::filler as *const (), l1_map::filler as *const ()]);
    // clones of containers of the operations: compiled in the units of their container's module
    black_box(<BTreeMap<u64, OutcomeDeployOperation> as Clone>::clone as *const ());
    black_box(<BTreeMap<u64, VoteGlobalAction> as Clone>::clone as *const ());
    black_box(<BTreeMap<u64, ValidatorL1VoteAction> as Clone>::clone as *const ());
    black_box(<Vec<(u64, OutcomeDeployOperation)> as Clone>::clone as *const ());
    black_box(<Vec<(u64, VoteGlobalAction)> as Clone>::clone as *const ());
    black_box(<Vec<(u64, ValidatorL1VoteAction)> as Clone>::clone as *const ());
    black_box(<VecDeque<(u64, OutcomeDeployOperation)> as Clone>::clone as *const ());
    black_box(<VecDeque<(u64, VoteGlobalAction)> as Clone>::clone as *const ());
    rows!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30);
}
