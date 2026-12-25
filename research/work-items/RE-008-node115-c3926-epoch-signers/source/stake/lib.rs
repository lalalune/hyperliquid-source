//! Stand-in for the validator weights 0x4224b30: only its signature is claimed. MIT.
use bl::{Address, L1Map};
/// The rows of #115 are wider: they carry more than the stake.
pub struct Stakes {
    pub limit: Option<u64>,
    pub rows: L1Map<Address, u64>,
}
#[inline(never)]
pub fn weights(stakes: &Stakes, chain: u8) -> L1Map<Address, u64> {
    let enough = |weight: &u64| stakes.limit != Some(0) && *weight > u64::from(chain);
    match &stakes.rows {
        L1Map::Small(rows) => rows.iter().filter(|(_, weight)| enough(weight)).copied().collect(),
        L1Map::Large(rows) => rows.iter().filter(|(_, weight)| enough(weight)).map(|(k, v)| (*k, *v)).collect(),
    }
}
