//! Stake-weighted median of the validators' prices (0x41f9720 in node #115). Compiled and compared, never run.
#![allow(improper_ctypes)]
use quantities::{sort_rows, Price, Stake};
use std::collections::{btree_map, BTreeMap, VecDeque};

#[global_allocator]
static ALLOCATOR: jem::Jem = jem::Jem;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);

pub enum Map<K, V> {
    Flat(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

impl<K: Ord, V> Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Map::Flat(rows) => match rows.binary_search_by(|(k, _)| k.cmp(key)) {
                Ok(i) => rows.get(i).map(|(_, value)| value),
                Err(_) => None,
            },
            Map::Tree(rows) => rows.get(key),
        }
    }
}

pub struct Context { pub staking: &'static u64, pub mode: u32 }

#[derive(Clone)]
pub struct Vote(pub f64);

// Callees with windows of their own. Only the calls are compared.
unsafe extern "Rust" {
    /// Current stake by active owner.
    safe fn far_stakes(mode: u32, staking: &u64) -> Map<Address, Stake>;
    /// Reports an overflow at the caller's place and returns.
    #[track_caller]
    safe fn far_overflow(kind: u32);
}

#[inline(always)]
#[track_caller]
fn add(a: u64, b: u64) -> u64 {
    match a.checked_add(b) {
        Some(sum) => sum,
        None => {
            far_overflow(0);
            a.saturating_add(b)
        }
    }
}

#[inline(always)]
fn median(rows: &Vec<(Address, Vote)>, stakes: &Map<Address, Stake>) -> Option<f64> {
    let kept = rows;
    let mut prices: Vec<(Price, Stake)> = rows.iter().filter_map(move |(validator, vote)| {
        // The collector gets one more reference than it uses.
        kept;
        let price = vote.0;
        if !price.is_finite() || price < 0.0 {
            return None;
        }
        let validator = *validator;
        stakes.get(&validator).map(|stake| (Price(price), *stake))
    }).collect();
    sort_rows(&mut prices);
    // The `Option` in the iterator keeps the weight that `checked_add` gives to an overflow.
    let total = prices.iter().map(|row| Some(row.1.0)).try_fold(0u64, |sum, stake| sum.checked_add(stake?))?;
    if total == 0 {
        return None;
    }
    let mut sum = 0u64;
    for (price, stake) in prices {
        sum = add(sum, stake.0);
        if sum > total / 2 {
            return Some(price.0);
        }
    }
    None
}

#[no_mangle]
pub fn weighted_median(context: &Context, votes: &[(Address, Vote)]) -> Option<f64> {
    let rows: Vec<(Address, Vote)> = votes.iter().cloned().collect();
    let (staking, mode) = (context.staking, context.mode);
    let stakes = far_stakes(mode, staking);
    let rows = rows;
    median(&rows, &stakes)
}

/// Further users of the drop glue and of the tree iterator, so that they stay functions.
#[no_mangle]
pub fn keep(a: Map<Address, Stake>, b: Map<Address, Stake>) { std::hint::black_box((a, b)); }
#[no_mangle]
pub fn keep_tree(a: BTreeMap<Address, Stake>) { std::hint::black_box(&a); }
#[no_mangle]
pub fn keep_rows(a: btree_map::IntoIter<Address, Stake>) { std::hint::black_box(&a); }
