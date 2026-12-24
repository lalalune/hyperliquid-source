//! Build of the indented JSON writer of the validator set. Never run.
#![forbid(unsafe_code)]
#![allow(dead_code)]
mod set;
use serde::Serialize;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Pretty<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;

/// A second user of the string writer, which keeps it out of line as in the target.
fn text(value: &std::fmt::Arguments, s: Pretty) -> serde_json::Result<()> {
    serde::Serializer::collect_str(s, value)
}

fn main() {
    black_box(text as fn(&_, _) -> _);
    black_box(serde_json::to_vec_pretty::<set::Signed> as *const ());
    black_box(serde_json::to_vec_pretty::<set::Voted> as *const ());
    black_box(set::ValidatorSet::serialize::<Pretty> as *const ());
}
