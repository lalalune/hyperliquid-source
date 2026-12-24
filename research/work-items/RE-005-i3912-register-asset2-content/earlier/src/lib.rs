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
