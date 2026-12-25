//! Maps from validator to signer, and the difference of two maps.
use base::{l1_map::L1Map, Address, Staking};

/// Keys whose values differ between the two maps, with both values.
#[inline]
pub fn differences<K: Ord + Copy, V: PartialEq + Copy>(a: &L1Map<K, V>, b: &L1Map<K, V>) -> L1Map<K, (Option<V>, Option<V>)> {
    a.keys().chain(b.keys()).filter_map(|k| {
        let (x, y) = (a.get(k).copied(), b.get(k).copied());
        (x != y).then_some((*k, (x, y)))
    }).collect()
}
/// The signer of each user that has one.
pub fn signers(staking: &Staking) -> L1Map<Address, Address> {
    staking.users.iter().filter_map(|u| staking.signer_of(*u).ok().map(|s| (*u, s))).collect()
}
/// The same rows in a map of their own.
pub fn copied(map: &L1Map<Address, Address>) -> L1Map<Address, Address> { map.iter().map(|(v, s)| (*v, *s)).collect() }
