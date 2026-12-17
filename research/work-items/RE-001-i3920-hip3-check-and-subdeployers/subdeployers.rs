#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Independently authored node #115 HIP-3 `SubDeployers` nested 23-variant
//! `Hip3DeployActionVariant` key and `L1Map<Hip3DeployActionVariant, BTreeSet<User>>`
//! lookup instantiation.
//!
//! Compiles with `rustc 1.95.0 (59807616e 2026-04-14)` (`--edition=2021 --crate-type=bin
//! -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie -C lto=thin
//! -C codegen-units=16 -C save-temps`) to reproduce two 100% raw-equal `rust-alloc`
//! `.text` FDEs (`0` relocations, `0` differing bytes) used by `SubDeployers`
//! permission lookup (`0x469e170`):
//! - `0x35bf6c0..0x35bf830` (`368 B` raw-equal: `NodeRef::search_tree<Immut, Hip3DeployActionVariant, BTreeSet<User>>`)
//! - `0x4552d70..0x4553089` (`793 B` raw-equal: `VecDeque<(Hip3DeployActionVariant, BTreeSet<User>)>::binary_search_by`)

use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Inner 8-variant `hip3Star` sub-action enum (niche bytes `0..=7`, outer ord `15`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StarAction {
    ModifyApproval,
    ModifyBackstopLiquidatorApproval,
    SetReduceOnly,
    Cancel,
    CancelAll,
    Order,
    SendAsset,
    SetOracle,
}

/// Outer 16-variant (`15` unit + `1` nested `Star(StarAction)` = `23` total)
/// HIP-3 sub-deployer action key enum. Rust niche layout places `Star(0..=7)`
/// in raw bytes `0..=7` while `Ord` sorts the `15` unit variants (`0..=14`,
/// raw bytes `8..=22`) before `Star` (`15`, raw bytes `0..=7`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Hip3DeployActionVariant {
    RegisterAsset,
    SetOracle,
    InsertMarginTable,
    SetFeeRecipient,
    HaltTrading,
    SetMarginTableIds,
    SetOpenInterestCaps,
    SetFundingMultipliers,
    SetMarginModes,
    SetDeployerFees,
    SetFundingInterestRates,
    DisableDex,
    SetPerpAnnotation,
    MigrateDexQuoteToken,
    SetFundingClamps,
    Star(StarAction),
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline(always)]
    fn find_small(deque: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
        deque.binary_search_by(|(k, _)| k.cmp(key))
    }

    #[inline(always)]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(deque) => Self::find_small(deque, key)
                .ok()
                .and_then(|idx| deque.get(idx).map(|(_, v)| v)),
            Self::Large(map) => map.get(key),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);

#[inline(never)]
pub fn subdep_contains(
    map: &L1Map<Hip3DeployActionVariant, BTreeSet<User>>,
    user: &User,
    selector: Hip3DeployActionVariant,
) -> bool {
    match map.get(&selector) {
        Some(set) => set.contains(user),
        None => false,
    }
}

#[inline(never)]
pub fn c1(
    m: &BTreeMap<Hip3DeployActionVariant, BTreeSet<User>>,
    k: &Hip3DeployActionVariant,
) -> bool {
    m.get(k).is_some()
}

#[inline(never)]
pub fn c2(
    m: &BTreeMap<Hip3DeployActionVariant, BTreeSet<User>>,
    k: &Hip3DeployActionVariant,
) -> usize {
    m.get(k).map_or(0, |s| s.len())
}

#[inline(never)]
pub fn c3(
    m: &BTreeMap<Hip3DeployActionVariant, BTreeSet<User>>,
    k: &Hip3DeployActionVariant,
    u: &User,
) -> bool {
    m.get(k).is_some_and(|s| s.contains(u))
}

#[inline(never)]
pub fn c4(
    m: &BTreeMap<Hip3DeployActionVariant, BTreeSet<User>>,
    k: &Hip3DeployActionVariant,
) -> bool {
    m.contains_key(k)
}

#[inline(never)]
pub fn c5(
    m: &BTreeMap<Hip3DeployActionVariant, BTreeSet<User>>,
    k: &Hip3DeployActionVariant,
) -> Option<usize> {
    m.get(k).map(|s| s.len())
}

#[inline(never)]
pub fn c6<'a>(
    m: &'a BTreeMap<Hip3DeployActionVariant, BTreeSet<User>>,
    k: &Hip3DeployActionVariant,
) -> Option<&'a BTreeSet<User>> {
    m.get(k)
}

#[inline(never)]
pub fn c7(
    m: &L1Map<Hip3DeployActionVariant, BTreeSet<User>>,
    k: Hip3DeployActionVariant,
) -> usize {
    m.get(&k).map_or(0, |s| s.len())
}

#[inline(never)]
pub fn c8(
    m: &L1Map<Hip3DeployActionVariant, BTreeSet<User>>,
    k: Hip3DeployActionVariant,
) -> bool {
    m.get(&k).is_some()
}

#[inline(never)]
pub fn c9<'a>(
    m: &'a BTreeMap<Hip3DeployActionVariant, BTreeSet<User>>,
    k: &Hip3DeployActionVariant,
) -> Option<(&'a Hip3DeployActionVariant, &'a BTreeSet<User>)> {
    m.get_key_value(k)
}

#[inline(never)]
pub fn c10(
    m: &BTreeMap<Hip3DeployActionVariant, BTreeSet<User>>,
    k: &Hip3DeployActionVariant,
) -> bool {
    let mut a = m.get(k).is_some();
    a ^= m.get(k).is_none();
    a
}

fn main() {
    core::hint::black_box(subdep_contains as *const () as usize);
    core::hint::black_box(c1 as *const () as usize);
    core::hint::black_box(c2 as *const () as usize);
    core::hint::black_box(c3 as *const () as usize);
    core::hint::black_box(c4 as *const () as usize);
    core::hint::black_box(c5 as *const () as usize);
    core::hint::black_box(c6 as *const () as usize);
    core::hint::black_box(c7 as *const () as usize);
    core::hint::black_box(c8 as *const () as usize);
    core::hint::black_box(c9 as *const () as usize);
    core::hint::black_box(c10 as *const () as usize);
}
