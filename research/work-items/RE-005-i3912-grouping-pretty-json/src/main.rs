//! Build of the indented JSON writer of the order grouping. Never run.
//! Everything but `grouping` and `fee` is a build device: other users of the shared writers.
#![forbid(unsafe_code)]
#![allow(dead_code)]
mod fee;
mod grouping;
mod set;
mod vote;
use serde::{Serialize, Serializer};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Pretty<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum Action {
    VoteGlobal(vote::VoteGlobalAction),
    Other(set::Signed),
}

#[derive(Serialize)]
struct More {
    a: u32,
    b: u32,
    c: u64,
    d: u64,
}

#[derive(Serialize)]
struct Orders {
    grouping: grouping::Grouping,
    b: u32,
}

fn words(v: &mut Vec<u32>, n: usize) {
    v.reserve(n)
}

fn text(value: &std::fmt::Arguments, s: Pretty) -> serde_json::Result<()> {
    s.collect_str(value)
}

fn main() {
    black_box(serde_json::to_vec_pretty::<fee::Fees> as *const ());
    black_box(words as fn(&mut _, _));
    black_box(text as fn(&_, _) -> _);
    black_box(serde_json::to_vec_pretty::<Action> as *const ());
    black_box(serde_json::to_vec_pretty::<More> as *const ());
    black_box(serde_json::to_vec_pretty::<Orders> as *const ());
    black_box(serde_json::to_vec_pretty::<set::Signed> as *const ());
    black_box(serde_json::to_vec_pretty::<set::Voted> as *const ());
    black_box(grouping::Grouping::serialize::<Pretty> as *const ());
    black_box(set::ValidatorSet::serialize::<Pretty> as *const ());
}
