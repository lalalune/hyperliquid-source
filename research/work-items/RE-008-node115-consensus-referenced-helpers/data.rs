#![forbid(unsafe_code)]
//! RE-008, node #115. Typed static data and panic sites for the consensus
//! deserializers and JSON object writer. No captured node code is linked.
use serde::de::{value::Error, value::SeqDeserializer, SeqAccess};
use serde_json::ser::{Formatter, PrettyFormatter};
use std::vec::IntoIter;

pub static RETIRED: &str = "struct RetiredSigner with 2 elements";
pub static VOTES: [&str; 3] = ["yes", "no", "abstain"];
pub static CATEGORIES: [&str; 4] = ["accelerated", "constitutional", "ecosystem", "electoral"];
pub static HEIGHT: [&str; 3] = ["height", "l1Hash", "signature"];
pub static SLOT: [&str; 3] = ["slotId", "ip", "maxGas"];

pub fn next(seq: &mut SeqDeserializer<IntoIter<u64>, Error>) -> Result<Option<u64>, Error> {
    seq.next_element()
}

pub fn start(f: &mut PrettyFormatter<'_>, w: &mut Vec<u8>) -> std::io::Result<()> {
    f.begin_object(w)
}

pub fn end(f: &mut PrettyFormatter<'_>, w: &mut Vec<u8>) -> std::io::Result<()> {
    f.end_object(w)
}
