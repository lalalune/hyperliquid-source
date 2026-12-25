//! An earlier crate that buffers fields. It compiles `RawVec::<(&str, Content)>::grow_one`, which is not inlined
//! and which later crates then share. In the node that function (0x43bc0c0) is reached through the GOT.
#![forbid(unsafe_code)]
use serde::Serialize;

#[derive(Serialize)]
pub enum Kind { Fields { a: u8, b: u8 } }

#[derive(Serialize)]
#[serde(tag = "type")]
pub enum Tagged { Kind(Kind) }

pub fn write(v: &Tagged) -> serde_json::Result<Vec<u8>> { serde_json::to_vec(v) }

/// The allocator of the program lives in another crate than the code under study: before linking, __rust_alloc is then an unknown call with two arguments.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
