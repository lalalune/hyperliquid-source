#![forbid(unsafe_code)]
// Use the independent RE-009 iterator model. Its Serialize impl is bypassed:
// these writers pass the iterator of pairs to collect_seq.
#[path = "../RE-009-i3923-abci-rmp-serde-wave10/abci_rmp_harness/base_l1map/src/lib.rs"]
mod base;

use base::L1Map;
use serde::{Serialize, Serializer};

type Writer<'a> = rmp_serde::Serializer<&'a mut Vec<u8>>;
type Result = std::result::Result<(), rmp_serde::encode::Error>;

#[inline]
fn write_pairs<K: Serialize, V: Serialize>(map: &L1Map<K, V>, writer: &mut Writer) -> Result {
    writer.collect_seq(map.iter())
}

// The two column widths come from the B-tree next methods. The element
// types are layout representatives only, including String for a 24-byte key.
macro_rules! writer {
    ($field:ident, $pairs:ident, $key:ty, $value:ty, $stride:literal) => {
        const _: () = assert!(std::mem::size_of::<($key, $value)>() == $stride);

        #[inline(never)]
        pub fn $field(map: &L1Map<$key, $value>, writer: &mut Writer) -> Result {
            write_pairs(map, writer)
        }

        // A second use keeps the monomorphized collector out of line.
        #[inline(never)]
        pub fn $pairs(it: base::L1MapIter<$key, $value>, writer: &mut Writer) -> Result {
            writer.collect_seq(it)
        }
    };
}

writer!(token_to_genesis, pairs_token_to_genesis, u64, [u64; 11], 96);
writer!(token_to_max_supply, pairs_token_to_max_supply, u64, u64, 16);
writer!(validator_to_profile, pairs_validator_to_profile, [u8; 20], [u64; 11], 112);
writer!(code_to_referrer, pairs_code_to_referrer, String, [u8; 20], 48);
writer!(reserve_accumulators, pairs_reserve_accumulators, u64, [u64; 9], 80);
