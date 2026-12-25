//! Compact serde_json writer of `serde::__private::ser::Content` (0x26040b0): an internally tagged enum whose
//! variant holds an enum with tuple and struct variants. Compiled only, never run.
#![allow(dead_code)]
use content_wire::{deploy, orders, text, user};
use serde::Serialize;
mod weight;
use std::{fs::File, hint::black_box, io::BufWriter};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn all<T: Serialize>() {
    black_box((|x: &T| serde_json::to_vec(x)) as fn(&T) -> serde_json::Result<Vec<u8>>);
    #[cfg(pretty)]
    black_box((|x: &T| serde_json::to_vec_pretty(x)) as fn(&T) -> serde_json::Result<Vec<u8>>);
    #[cfg(file)]
    black_box((|x: &T, f: File| serde_json::to_writer(BufWriter::new(f), x)) as fn(&T, File) -> serde_json::Result<()>);
    #[cfg(filepretty)]
    black_box((|x: &T, f: File| serde_json::to_writer_pretty(BufWriter::new(f), x)) as fn(&T, File) -> serde_json::Result<()>);
    #[cfg(msgpack)]
    black_box((|x: &T| rmp_serde::to_vec_named(x)) as fn(&T) -> Result<Vec<u8>, rmp_serde::encode::Error>);
    #[cfg(msgpack2)]
    black_box((|x: &T| rmp_serde::to_vec(x)) as fn(&T) -> Result<Vec<u8>, rmp_serde::encode::Error>);
}

fn main() {
    #[cfg(w1)]
    black_box(<Vec<weight::Mark> as weight::Weight>::weigh as fn(u64));
    all::<deploy::Deploy>();
    #[cfg(more1)] { all::<deploy::Change>(); all::<deploy::Prices>(); all::<Vec<deploy::Deploy>>(); }
    #[cfg(more2)] { all::<orders::Batch>(); all::<orders::Cancel>(); all::<orders::Modify>(); all::<orders::Twap>(); }
    #[cfg(more3)] { all::<user::Send>(); all::<user::Leverage>(); all::<user::Vote>(); all::<user::Limits>(); all::<user::Nothing>(); }
    #[cfg(text)] { all::<text::Text>(); }
    #[cfg(text2)] { all::<Vec<text::Text>>(); }
    #[cfg(value)] { all::<serde_json::Value>(); }
    #[cfg(raw)] { all::<Box<serde_json::value::RawValue>>(); }
    #[cfg(grow)] { black_box((|v: &mut Vec<u64>, x: u64| v.push(x)) as fn(&mut Vec<u64>, u64)); }
    #[cfg(reserve)] { black_box((|v: &mut Vec<u64>, x: &[u64]| v.extend_from_slice(x)) as fn(&mut Vec<u64>, &[u64])); }
}
