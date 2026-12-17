#![forbid(unsafe_code)]
//! Instantiate both address searches with the value layout from RE-010 dispatch admission.
use std::collections::{BTreeMap, VecDeque};
pub type Address = [u8; 20];
#[repr(C, align(8))]
pub struct Vault {
    before: [u8; 0xa0],
    target: Address,
}
pub fn locate(rows: &VecDeque<(Address, Vault)>, key: &Address) -> Result<usize, usize> {
    rows.binary_search_by(|(k, _)| k.cmp(key))
}
pub fn contains(rows: &BTreeMap<Address, Vault>, key: &Address) -> bool {
    rows.contains_key(key)
}
pub fn target(rows: &BTreeMap<Address, Vault>, key: &Address) -> Option<Address> {
    rows.get(key).map(|v| v.target)
}
pub fn key<'a>(
    rows: &'a BTreeMap<Address, Vault>,
    key: &Address,
) -> Option<(&'a Address, &'a Vault)> {
    rows.get_key_value(key)
}
