//! State writer of a record with the fields `hvs`, `a` and `b` (0x50de520). Compiled only, never run.
#![allow(dead_code)]
#[cfg(act)]
mod action;
mod record;
mod weight;
use std::{collections::BTreeMap, hint::black_box};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn keep<T: serde::Serialize>() {
    black_box(fu::write_value::<T> as fn(&T, &str) -> anyhow::Result<()>);
}

fn main() {
    keep::<record::Record>();
    #[cfg(w1)]
    black_box(<Vec<weight::Mark> as weight::Weight>::weigh as fn(u64));
    #[cfg(act)]
    keep::<action::Action>();
    #[cfg(actw)]
    black_box(<action::Mark as weight::Weight>::weigh as fn(u64));
    #[cfg(r1)]
    black_box(<rmp_serde::encode::Error as weight::Weight>::weigh as fn(u64));
    #[cfg(actl)]
    black_box(action::Mark::list as fn(&mut _, &_) -> _);
    #[cfg(o1)]
    black_box(<std::ffi::OsStr as weight::Weight>::weigh as fn(u64));
    #[cfg(call)]
    black_box(<std::ffi::OsStr as weight::Caller>::list as fn(&mut _, &_) -> _);
    #[cfg(maps)]
    keep::<BTreeMap<String, u64>>();
    #[cfg(wide)]
    keep::<record::Wide>();
    #[cfg(text)]
    keep::<record::Text>();
    #[cfg(seq2)]
    keep::<record::Lists>();
    #[cfg(num)]
    keep::<u64>();
    #[cfg(reserve)]
    black_box((|v: &mut Vec<u64>, x: &[u64]| v.extend_from_slice(x)) as fn(&mut Vec<u64>, &[u64]));
}
