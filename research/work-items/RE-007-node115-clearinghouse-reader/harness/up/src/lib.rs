//! First user of the reader. rustc keeps one instance of an `#[inline(never)]` generic for a crate and all crates above it, so the
//! two instances of `any_num` that the reader calls come from this crate and the reader reaches them through a slot, as in the node.
//! `any_num` depends on the input and the visitor, not on the configuration of the deserializer. With another configuration here,
//! no other function of the reader is shared with this crate.
#![forbid(unsafe_code)]
use serde::Deserialize;
#[inline(never)]
pub fn first(b: &[u8]) {
    let mut d = rmp_serde::Deserializer::from_read_ref(b).with_human_readable();
    let _ = std::hint::black_box(p05_json::oracle_hip3::Clearinghouse::deserialize(&mut d));
}
