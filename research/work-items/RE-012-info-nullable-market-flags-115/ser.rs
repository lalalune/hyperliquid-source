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

#[derive(Serialize)]
pub struct Token(usize);
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Flags {
    is_reduce_only: bool,
    is_backstop_liquidator_deposit_allowed: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Market {
    borrow_yearly_rate: Amount,
    supply_yearly_rate: Amount,
    balance: Amount,
    utilization: Option<Amount>,
    oracle_px: Option<Amount>,
    ltv: Amount,
    total_supplied: Option<Amount>,
    total_borrowed: Option<Amount>,
}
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
#[no_mangle]
pub fn display(s: &mut serde_json::Serializer<&mut Vec<u8>>, v: &u64) -> serde_json::Result<()> {
    s.collect_str(v)
}
#[no_mangle]
pub fn writer(s: &mut Vec<u8>, v: u64) -> serde_json::Result<()> {
    serde_json::to_writer(s, &v)
}
#[no_mangle]
pub fn numbers(s: &mut Vec<u8>, v: &[Token]) -> serde_json::Result<()> {
    serde_json::to_writer(s, v)
}

#[no_mangle]
pub fn flags(
    s: &mut serde_json::Serializer<&mut Vec<u8>>,
    v: &L1Map<String, State>,
) -> serde_json::Result<()> {
    v.serialize(s)
}
#[no_mangle]
pub fn markets(
    s: &mut serde_json::Serializer<&mut Vec<u8>>,
    v: &L1Map<Token, Reserve>,
) -> serde_json::Result<()> {
    v.serialize(s)
}

#[cfg(not(required))]
type Reserve = Option<Market>;
#[cfg(required)]
type Reserve = Market;
#[cfg(not(required))]
type State = Option<Flags>;
#[cfg(required)]
type State = Flags;
const _: () = {
    assert!(size_of::<Reserve>() == 96 && size_of::<State>() == 2);
    assert!(size_of::<(Token, Reserve)>() == 104 && size_of::<(String, State)>() == 32);
    assert!(std::mem::offset_of!(Market, utilization) == 0);
    assert!(std::mem::offset_of!(Flags, is_reduce_only) == 0);
};
