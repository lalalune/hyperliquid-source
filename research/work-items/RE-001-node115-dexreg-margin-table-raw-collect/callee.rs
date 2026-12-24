// MIT. Stand-in callee crate for RE-001-node115-dexreg-margin-table-raw-collect. RawMarginTier and
// RawMarginTable follow src/clearinghouse/src/margin_table_registration.rs (String at +0, tiers Vec at +0x18);
// MarginTable is a 64-byte layout stand-in. to_raw stands for node 0x469bca0 (GOT slot 0x64e5058, unregistered),
// which returns Option<RawMarginTable> (None = i64::MIN in the String capacity); its body here is a stand-in.
pub struct MarginTable(pub [u64; 8]);
#[derive(Clone, Copy)]
pub struct RawMarginTier { pub lower_bound: u64, pub max_leverage: std::num::NonZeroU8 }
pub struct RawMarginTable { pub description: String, pub margin_tiers: Vec<RawMarginTier> }
#[inline(never)]
pub fn to_raw(t: &MarginTable) -> Option<RawMarginTable> {
    std::hint::black_box(t as *const MarginTable);
    None
}
