//! Validator key of a signer at an epoch, and the reward rate per step.
//! Names are ours. Functions marked "contract" have opaque or stand-in bodies.
//!
//! The modules put the map iterator and the rate formula in their own codegen
//! units. They are inlined at ThinLTO time, as they appear to be in the node.
#![allow(dead_code)]
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Key([u8; 32]);

pub mod l1_map {
    use super::black_box;
    use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

    /// Sorted ring while small, B-tree once large.
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    pub enum Iter<'a, K, V> {
        Small(vec_deque::Iter<'a, (K, V)>),
        Large(btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Small(rows) => rows.next().map(|(k, v)| (k, v)),
                Self::Large(rows) => tree_step(rows),
            }
        }
    }
    /// Contract.
    #[inline(never)]
    pub fn tree_step<'a, K, V>(rows: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
        rows.next()
    }
    /// Contract.
    #[inline(never)]
    pub fn position<K: Ord, V>(rows: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
        black_box((rows, key));
        black_box(Ok(0))
    }
    impl<K: Ord, V> L1Map<K, V> {
        #[inline]
        pub fn iter(&self) -> Iter<'_, K, V> {
            match self {
                Self::Small(rows) => Iter::Small(rows.iter()),
                Self::Large(rows) => Iter::Large(rows.iter()),
            }
        }
        #[inline]
        pub fn get(&self, key: &K) -> Option<&V> {
            match self {
                Self::Small(rows) => rows.get(position(rows, key).ok()?).map(|(_, v)| v),
                Self::Large(rows) => rows.get(key),
            }
        }
    }
}

pub mod snapshot {
    use super::{Address, Key, black_box, l1_map::*};

    #[repr(C)]
    pub struct Validator {
        stake: [u64; 4],
        signer: Address,
        rest: [u32; 5],
    }
    pub struct Epoch {
        validators: L1Map<Key, Validator>,
        other: [u64; 2],
    }
    #[repr(C)]
    pub struct Epochs {
        by_epoch: L1Map<u64, Epoch>,
    }
    #[repr(u16)]
    pub enum UserError {
        Wide([u128; 6]) = 0,
        NotActive = 0x2b,
        NoEpoch(Option<u64>) = 0x9b,
        Last = 0x1a1,
    }
    impl Drop for UserError {
        #[inline]
        fn drop(&mut self) {
            drop_error(self)
        }
    }
    /// Contract.
    #[inline(never)]
    fn drop_error(error: &mut UserError) {
        black_box(error);
    }
    impl Epochs {
        #[inline]
        pub fn epoch(&self, epoch: u64) -> Result<&Epoch, UserError> {
            self.by_epoch.get(&epoch).ok_or_else(|| UserError::NoEpoch(None))
        }
    }
    impl Epoch {
        /// The last validator whose signer is `signer`.
        #[inline]
        pub fn key_of(&self, signer: &Address) -> Option<Key> {
            let mut found = None;
            for (key, validator) in self.validators.iter() {
                if validator.signer != *signer {
                    continue;
                }
                found = Some(*key);
            }
            found
        }
    }
}

pub mod stakes {
    use super::{black_box, l1_map::*};

    pub struct Stake {
        epoch_min: u64,
        total: u64,
    }
    #[repr(C)]
    pub struct Round {
        head: [u64; 2],
        stakes: L1Map<[u8; 20], Stake>,
        tail: [u64; 4],
    }
    #[repr(C)]
    pub struct Rounds([u64; 7]);
    impl Rounds {
        /// Contract.
        #[inline(never)]
        pub fn at(&self, round: u64) -> Option<(&u64, &Round)> {
            black_box((self, round));
            black_box(None)
        }
    }
    /// Contract.
    #[inline(never)]
    fn checked_sum(stakes: impl Iterator<Item = u64>) -> Option<u64> {
        let mut sum = 0u64;
        for stake in stakes {
            sum = sum.checked_add(stake)?;
        }
        Some(sum)
    }
    impl Round {
        #[inline]
        pub fn total(&self) -> Option<u64> {
            checked_sum(self.stakes.iter().map(|(_, stake)| stake.total))
        }
    }
}

pub mod curve {
    /// Yearly rate for the staked share of the supply, spread over the steps of a year.
    pub fn rate_per_step(staked_share: f64, step_secs: f64) -> f64 {
        let steps = if step_secs.is_finite() { 31_557_600.0 / step_secs } else { f64::INFINITY };
        let steps = Some(steps).filter(|steps| steps.is_finite()).unwrap_or(0.0);
        let rate = 0.015 / staked_share.sqrt().max(0.015);
        (rate + rate * rate * -0.5) / steps
    }
}

#[repr(C)]
pub struct Staking {
    head: [u64; 9],
    rounds: stakes::Rounds,
    round: u64,
    middle: [u64; 70],
    step_millis: u64,
}

#[unsafe(no_mangle)]
pub fn signer_key(epochs: &snapshot::Epochs, signer: &Address, epoch: u64) -> Result<Key, snapshot::UserError> {
    let epoch = epochs.epoch(epoch)?;
    let Some(key) = epoch.key_of(signer) else {
        return Err(snapshot::UserError::NotActive);
    };
    Ok(key)
}

#[unsafe(no_mangle)]
pub fn reward_rate(staking: &Staking, supply: Option<u64>) -> Option<f64> {
    let (_, round) = staking.rounds.at(staking.round)?;
    let zero = Some(0.0);
    let Some(supply) = supply else { return zero };
    let Some(total) = round.total() else { return zero };
    if supply == 0 {
        return zero;
    }
    Some(curve::rate_per_step(total as f64 / supply as f64, staking.step_millis as f64 / 1000.0))
}

/// Keeps the contracts out of line.
#[unsafe(no_mangle)]
pub fn keep(
    a: &mut std::collections::btree_map::Iter<'static, Key, snapshot::Validator>,
    b: &std::collections::VecDeque<(u64, snapshot::Epoch)>, k: &u64,
) -> bool {
    l1_map::tree_step(a).is_some() && l1_map::position(b, k).is_ok()
}
