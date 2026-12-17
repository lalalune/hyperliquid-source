use std::cmp::Reverse;
use std::collections::BTreeSet;

/// 0x4362f3c..0x4362f84 and 0x436321a..0x4363246.
/// The final tie break compares all 20 bytes of the owner, before signer lookup.
pub fn rank_owners(rows: &mut [([u8; 20], u64)], protected: &BTreeSet<[u8; 20]>) {
    rows.sort_by_key(|&(owner, minimum)| (!protected.contains(&owner), Reverse(minimum), owner));
}
