//! MessagePack reader of `BTreeSet<AbstractionReturn>`: node #115 `0x4820030..0x4820231`.
#![forbid(unsafe_code)]

use serde::Deserialize;
use std::collections::BTreeSet;
use std::hint::black_box;

/// Four variants with one 64-bit payload each. The type name is in the node; the variant names are placeholders.
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(test, derive(Debug))]
pub enum AbstractionReturn {
    V0(u64),
    V1(u64),
    V2(u64),
    V3(u64),
}

type Set = Result<BTreeSet<AbstractionReturn>, rmp_serde::decode::Error>;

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
    fn rejects_bin_bytes_for_enum_and_decodes_map_encoded_variants() {
        // MessagePack bin8 (0xc4, len=1) passes u8 items into SeqVisitor; enum rejects integer element
        let bin_payload = [0xc4u8, 1, 0];
        let err: Set = rmp_serde::from_slice(&bin_payload);
        assert!(err.is_err());

        // MessagePack fixarray(2) of { "V0": 42 }, { "V2": 7 }
        let ok_payload = [
            0x92u8,
            0x81, 0xa2, b'V', b'0', 42,
            0x81, 0xa2, b'V', b'2', 7,
        ];
        let set: BTreeSet<AbstractionReturn> = rmp_serde::from_read(&ok_payload[..]).unwrap();
        assert_eq!(
            set,
            BTreeSet::from([AbstractionReturn::V0(42), AbstractionReturn::V2(7)])
        );
    }
}
