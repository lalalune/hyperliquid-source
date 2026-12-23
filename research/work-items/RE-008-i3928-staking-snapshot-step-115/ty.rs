#![allow(dead_code)]
//! Types for probe.rs of RE-008-i3928-staking-snapshot-step-115. Names are ours.
//! NaiveDateTime has the chrono layout (ymdf i32, secs u32, frac u32) and
//! timestamp is the chrono days-from-CE arithmetic.
use std::collections::{BTreeMap, VecDeque};
#[derive(Clone)]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord + Copy, V> L1Map<K, V> {
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            L1Map::Small(rows) => rows.len(),
            L1Map::Large(rows) => rows.len(),
        }
    }
    #[inline]
    pub fn first_key(&self) -> Option<&K> {
        match self {
            L1Map::Small(rows) => rows.front().map(|row| &row.0),
            L1Map::Large(rows) => rows.first_key_value().map(|row| row.0),
        }
    }
    #[inline(never)]
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self {
            L1Map::Small(rows) => match rows.binary_search_by(|row| row.0.cmp(&key)) {
                Ok(i) => Some(std::mem::replace(&mut rows[i].1, value)),
                Err(i) => { rows.insert(i, (key, value)); None }
            },
            L1Map::Large(rows) => rows.insert(key, value),
        }
    }
    #[inline(never)]
    pub fn pop_first(&mut self) -> Option<(K, V)> {
        match self {
            L1Map::Small(rows) => rows.pop_front(),
            L1Map::Large(rows) => rows.pop_first(),
        }
    }
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct NaiveDateTime { pub ymdf: i32, pub secs: u32, pub frac: u32 }

impl NaiveDateTime {
    #[inline]
    pub fn num_days_from_ce(&self) -> i32 {
        let mut year = (self.ymdf >> 13) - 1;
        let mut ndays = 0;
        if year < 0 {
            let excess = 1 + (-year) / 400;
            year += excess * 400;
            ndays -= excess * 146_097;
        }
        let div_100 = year / 100;
        ndays += ((year * 1461) >> 2) - div_100 + (div_100 >> 2);
        ndays + ((self.ymdf >> 4) & 0x1ff)
    }
    #[inline]
    pub fn timestamp(&self) -> i64 {
        let days = self.num_days_from_ce() - 719_163;
        days as i64 * 86_400 + self.secs as i64
    }
}

#[derive(Clone)]
pub struct Validator {
    pub keys: L1Map<[u8; 32], ()>,
    pub tail: [u64; 5],
}

#[derive(Clone)]
pub struct Snapshot {
    pub validators: L1Map<[u8; 32], Validator>,
    pub time: NaiveDateTime,
}

