//! Clean-room #115 reconstruction of 23 action-dispatch (`#3924`) constant
//! `Action::assets_to_check` admission-key set builders called by the 92-entry
//! key selectors (`0x2bdb5b0`, `0x4e0fd10`, `0x4e10080`).
//!
//! Target binary: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//! Zero external crates; `#![forbid(unsafe_code)]`; deterministic under pinned
//! `rustc 1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Ord, PartialOrd, Eq, PartialEq)]
pub enum Market {
    Perp(usize),
    Spot(usize),
}

#[derive(Clone, Copy, Debug, Ord, PartialOrd, Eq, PartialEq)]
pub enum AdmissionKey {
    Dex(usize),
    Market(Market),
    Token(usize),
    Outcome,
    Explicit(bool),
}

#[repr(u16)]
#[derive(Debug)]
pub enum Error {
    First = 0,
    Msg(String) = 1,
    InvalidToken = 0xfa,
    Other([u128; 6]) = 417,
}

/// 109 B family (`0x4fea550`, `0x567dc10`, `0x59f7360`):
/// constructs a single-element `BTreeSet` containing `AdmissionKey::Outcome`
/// with outlined `BTreeMap::insert`.
#[inline(never)]
pub fn outcome_insert() -> Result<BTreeSet<AdmissionKey>, Error> {
    let mut keys = BTreeSet::new();
    keys.insert(AdmissionKey::Outcome);
    Ok(keys)
}

/// 118 B family (12 FDEs: `0x2398c40`..`0x59da560`):
/// constructs a single-element `BTreeSet` containing `AdmissionKey::Dex(0)`
/// with outlined `BTreeMap::insert`.
#[inline(never)]
pub fn dex0_insert() -> Result<BTreeSet<AdmissionKey>, Error> {
    let mut keys = BTreeSet::new();
    keys.insert(AdmissionKey::Dex(0));
    Ok(keys)
}

/// 128 B family (`0x26683f0`, `0x283bfa0`, `0x283c630`):
/// constructs a single-element `BTreeMap<AdmissionKey, ()>` (same layout as
/// `BTreeSet<AdmissionKey>`) containing `AdmissionKey::Outcome` via
/// `VacantEntry::insert_entry`.
#[inline(never)]
pub fn outcome_insert_entry() -> Result<BTreeMap<AdmissionKey, ()>, Error> {
    let mut keys = BTreeMap::new();
    keys.entry(AdmissionKey::Outcome).insert_entry(());
    Ok(keys)
}

/// 137 B family (`0x262bb70`, `0x273fd20`, `0x283b490`, `0x283c020`, `0x283c770`):
/// constructs a single-element `BTreeMap<AdmissionKey, ()>` containing
/// `AdmissionKey::Dex(0)` via `VacantEntry::insert_entry`.
#[inline(never)]
pub fn dex0_insert_entry() -> Result<BTreeMap<AdmissionKey, ()>, Error> {
    let mut keys = BTreeMap::new();
    keys.entry(AdmissionKey::Dex(0)).insert_entry(());
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcome_and_dex0_builders_return_exact_singleton_sets() {
        let s_out = outcome_insert().expect("outcome_insert ok");
        assert_eq!(s_out.len(), 1);
        assert!(s_out.contains(&AdmissionKey::Outcome));

        let s_dex = dex0_insert().expect("dex0_insert ok");
        assert_eq!(s_dex.len(), 1);
        assert!(s_dex.contains(&AdmissionKey::Dex(0)));

        let m_out = outcome_insert_entry().expect("outcome_insert_entry ok");
        assert_eq!(m_out.len(), 1);
        assert!(m_out.contains_key(&AdmissionKey::Outcome));

        let m_dex = dex0_insert_entry().expect("dex0_insert_entry ok");
        assert_eq!(m_dex.len(), 1);
        assert!(m_dex.contains_key(&AdmissionKey::Dex(0)));
    }

    #[test]
    fn type_layouts_match_node115_admission_abi() {
        assert_eq!(std::mem::size_of::<AdmissionKey>(), 16);
        assert_eq!(std::mem::size_of::<Error>(), 112);
        assert_eq!(std::mem::size_of::<Result<BTreeSet<AdmissionKey>, Error>>(), 112);
        assert_eq!(std::mem::size_of::<Result<BTreeMap<AdmissionKey, ()>, Error>>(), 112);
    }
}
