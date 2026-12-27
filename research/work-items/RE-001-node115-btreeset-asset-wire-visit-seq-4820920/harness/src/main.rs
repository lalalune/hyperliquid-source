//! MessagePack reader of `BTreeSet<AssetWire>`: node #115 `0x4820920..0x4820a9c`.
#![forbid(unsafe_code)]

use serde::Deserialize;
use std::collections::BTreeSet;
use std::hint::black_box;

/// Asset index as it travels on the wire.
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(test, derive(Debug))]
pub struct AssetWire(pub u32);

type Set = Result<BTreeSet<AssetWire>, rmp_serde::decode::Error>;

/// Reads the set from a borrowed slice and from a reader, then consumes it by value and by drop.
/// The consumers only decide what the compiler inlines. They are not a claim about the node's callers.
fn main() {
    let bytes: Vec<u8> = std::env::args().flat_map(String::into_bytes).collect();
    let set: Set = rmp_serde::from_slice(&bytes);
    black_box(set.is_ok());
    let set: Set = rmp_serde::from_read(&bytes[..]);
    black_box(set.is_ok());
    let set: Set = rmp_serde::from_slice(&bytes);
    for item in set.into_iter().flatten() {
        black_box(item);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_msgpack_array_and_exercises_bin_seq_visitor() {
        // MessagePack bin8 (0xc4, len=3) passes u8 elements via SeqDeserializer into
        // BTreeSet<AssetWire>'s SeqVisitor::visit_seq (0x4820920), where U8Deserializer
        // invokes AssetWire::deserialize (0x50bf8e0) -> Syntax error expecting tuple struct.
        let bin_payload = [0xc4u8, 3, 7, 1, 7];
        let err: Set = rmp_serde::from_slice(&bin_payload);
        assert!(err.is_err());

        // MessagePack fixarray (0x92) of [2, 1] -> BTreeSet {1, 2}
        let arr_payload = [0x92u8, 2, 1];
        let set2: BTreeSet<AssetWire> = rmp_serde::from_read(&arr_payload[..]).unwrap();
        assert_eq!(set2, BTreeSet::from([AssetWire(1), AssetWire(2)]));
    }
}
