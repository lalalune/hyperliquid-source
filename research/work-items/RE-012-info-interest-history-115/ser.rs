// SPDX-License-Identifier: MIT
//! Hybrid iterator adapted from the MIT RE-012-info-borrow-lend-rows-115 probe.
mod l1map {
    pub struct Rows<I>(I);
    impl<I: Iterator> Iterator for Rows<I> {
        type Item = I::Item;
        fn next(&mut self) -> Option<Self::Item> {
            self.0.next()
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            self.0.size_hint()
        }
    }
    use std::collections::{BTreeMap, VecDeque};
    #[derive(Clone)]
    pub enum L1Map<K, V> {
        Ring(VecDeque<(K, V)>),
        Tree(BTreeMap<K, V>),
    }
    pub enum Iter<'a, K, V> {
        Ring(std::collections::vec_deque::Iter<'a, (K, V)>),
        Tree(std::collections::btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Ring(q) => q.next().map(|(k, v)| (k, v)),
                Self::Tree(t) => t.next(),
            }
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            match self {
                Self::Ring(q) => q.size_hint(),
                Self::Tree(t) => t.size_hint(),
            }
        }
    }
    impl<K, V> L1Map<K, V> {
        pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
            Rows(match self {
                Self::Ring(q) => Iter::Ring(q.iter()),
                Self::Tree(t) => Iter::Tree(t.iter()),
            })
        }
    }
}
use l1map::L1Map;

use serde::{Serialize, Serializer};
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

#[cfg(not(integer))]
type Day = chrono::NaiveDate;
#[cfg(integer)]
type Day = i32;

pub struct Amount(f64);
impl Serialize for Amount {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format_amount(self.0))
    }
}
// Adapted from RE-012-i3921-info-api-rebuild-amount-body/amount.rs (MIT).
#[no_mangle]
#[inline(never)]
pub fn format_amount(value: f64) -> String {
    let mut text = format!("{value:.10}");
    if text.is_empty() {
        return text;
    }
    while text.ends_with("0") && (text.len() == 1 || !text.ends_with(".0")) {
        text.truncate(text.len() - 1);
    }
    if text == "-0.0" {
        "0.0".to_owned()
    } else {
        text
    }
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Supply {
    usdc_supply: Amount,
    effective_rate: Amount,
    interest: Amount,
    active: bool,
}
#[no_mangle]
pub fn supply(
    s: &mut serde_json::Serializer<&mut Vec<u8>>,
    v: &L1Map<Day, Supply>,
) -> serde_json::Result<()> {
    v.serialize(s)
}
const _: () = {
    assert!(size_of::<Day>() == 4);
    assert!(size_of::<Supply>() == 32);
    assert!(size_of::<(Day, Supply)>() == 40);
    assert!(std::mem::offset_of!(Supply, active) == 24);
};
