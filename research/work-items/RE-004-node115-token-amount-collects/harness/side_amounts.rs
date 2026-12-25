//! 0x5b753b0: amounts per user from an `L1Map` that is consumed.
#[cfg(not(test))]
mod jem;
mod l1_map;

use l1_map::L1Map;
use std::{
    collections::{btree_map, vec_deque},
    hint::black_box,
};

include!("spot.rs");

pub type Address = [u8; 20];

pub enum IntoRows<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}

impl<K, V> Iterator for IntoRows<K, V> {
    type Item = (K, V);
    #[inline]
    fn next(&mut self) -> Option<(K, V)> {
        match self {
            Self::Small(rows) => rows.next(),
            Self::Large(rows) => rows.next(),
        }
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(rows) => rows.size_hint(),
            Self::Large(rows) => rows.size_hint(),
        }
    }
}

#[inline]
fn into_rows<K, V>(map: L1Map<K, V>) -> IntoRows<K, V> {
    match map {
        L1Map::Small(rows) => IntoRows::Small(rows.into_iter()),
        L1Map::Large(rows) => IntoRows::Large(rows.into_iter()),
    }
}

/// The amount of every user in units of `token`, or 0 when the token or the amount is absent.
#[inline(never)]
pub fn side_amounts(amounts: L1Map<Address, Option<u64>>, token: &Option<u64>, meta: &SpotMeta) -> Vec<(Address, f64)> {
    into_rows(amounts)
        .map(move |(user, wei)| {
            let amount = match (token, wei) {
                (Some(token), Some(wei)) => meta.to_f64(*token, wei),
                _ => 0.0,
            };
            (user, amount)
        })
        .collect()
}

pub fn keep() -> usize {
    black_box(side_amounts as *const () as usize)
}

#[cfg(test)]
mod tests {
    use super::{sample as meta, *};

    fn map(n: u8) -> L1Map<Address, Option<u64>> {
        let mut map = L1Map::new();
        (0..n).rev().for_each(|i| drop(map.insert([i; 20], (i % 2 == 0).then_some(u64::from(i) * 100))));
        map
    }

    #[test]
    fn both_storage_forms_keep_order() {
        let meta = meta(&[0, 2]);
        for n in [0, 1, 7, 64, 100] {
            assert_eq!(map(n).is_large(), n > 64);
            let want: Vec<_> = (0..n).map(|i| ([i; 20], if i % 2 == 0 { f64::from(i) } else { 0.0 })).collect();
            assert_eq!(side_amounts(map(n), &Some(1), &meta), want);
        }
    }

    #[test]
    fn no_token_gives_zero_without_a_lookup() {
        assert!(side_amounts(map(9), &None, &meta(&[])).iter().all(|row| row.1 == 0.0));
    }

    #[test]
    #[should_panic]
    fn an_amount_needs_a_token_row() {
        side_amounts(map(1), &Some(3), &meta(&[1]));
    }
}
