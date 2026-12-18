// SPDX-License-Identifier: MIT
//! Hybrid iterator adapted from the MIT RE-012-info-borrow-lend-rows-115 probe.
mod l1map {
    pub struct Rows<I>(pub I);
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
type Key = [u8; 20];
#[repr(C)]
pub struct Stake {
    wei: u64,
    time: chrono::NaiveDateTime,
}
#[repr(C)]
pub struct Token {
    prefix: [u8; 73],
    decimals: u8,
    tail: [u8; 344 - 74],
}
#[repr(C)]
pub struct State {
    pad: [u8; 128],
    native: Option<usize>,
    space: [u8; 0xa8 - 0x90],
    tokens: Vec<Token>,
    more: [u8; 0x19e8 - 0xc0],
    users: L1Map<Key, L1Map<Key, Stake>>,
}
impl<V> L1Map<Key, V> {
    #[inline(always)]
    fn get(&self, k: &Key) -> Option<&V> {
        match self {
            Self::Ring(q) => q
                .binary_search_by(|p| p.0.cmp(k))
                .ok()
                .and_then(|i| q.get(i))
                .map(|p| &p.1),
            Self::Tree(t) => t.get(k),
        }
    }
}
#[repr(C)]
pub struct Row {
    pub amount: f64,
    pub lock: u64,
    pub validator: Key,
}
const UNITS: [f64; 256] = {
    let mut v = [1.; 256];
    let mut i = 1;
    while i < 256 {
        v[i] = v[i - 1] * 10.;
        i += 1;
    }
    v
};
pub fn ms(t: chrono::NaiveDateTime) -> u64 {
    t.and_utc().timestamp_millis().max(0) as u64
}
impl State {
    fn unit(i: usize, s: &Self) -> f64 {
        UNITS[s.tokens.get(i).unwrap().decimals as usize]
    }
}
#[no_mangle]
pub fn deleg(s: &State, k: &Key) -> Vec<Row> {
    #[cfg(missing)]
    let index = s.native.unwrap_or_default();
    #[cfg(not(missing))]
    let Some(index) = s.native
    else {
        return vec![];
    };
    let Some(map) = s.users.get(k) else {
        return vec![];
    };
    map.iter()
        .map(|(validator, v)| Row {
            validator: *validator,
            amount: v.wei as f64 / State::unit(index, s),
            lock: ms(v.time),
        })
        .collect()
}
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<(Key, L1Map<Key, Stake>)>() == 56);
    assert!(size_of::<(Key, Stake)>() == 48);
    assert!(size_of::<Row>() == 40);
    assert!(size_of::<Token>() == 344);
    assert!(offset_of!(State, native) == 128 && offset_of!(State, tokens) == 168);
    assert!(offset_of!(State, users) == 0x19e8);
};
