// SPDX-License-Identifier: MIT
//! Independent #115 tracker probe for 0x366f430.
use books::{Key, Map};
use node115_base::l1_map::{Entry, L1Map};
use node115_base::time::NaiveDateTime as Stamp;
use std::collections::{btree_map, vec_deque};
use std::mem::ManuallyDrop;
use support::{Address, Meta, Oracle, Quote, Row};
include!("jem.rs");
// Keep the cross-crate config ABI opaque. This links only to support::config.
extern "Rust" {
    #[link_name = "config"]
    fn linked_config(p: &support::policy::Policies, key: Key) -> support::policy::Config;
}

// Owning iterator over either representation. Based on the MIT model in
// RE-010-i3912-l1map-iterator-drops.
pub enum IntoIter<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}
impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<(K, V)> {
        match self {
            Self::Small(rows) => rows.next(),
            Self::Large(tree) => tree.next(),
        }
    }
}

use support::Error;
#[repr(transparent)]
struct Failure(Error);
impl Drop for Failure {
    fn drop(&mut self) {
        discard(&mut self.0)
    }
}
#[inline(never)]
fn discard(e: &mut Error) {
    support::discard(e)
}
#[inline(never)]
fn entry(map: &mut L1Map<Key, Row>, key: Key) -> Entry<'_, Key, Row> {
    support::entry(map, key)
}
#[inline(never)]
fn ensure<'a>(e: Entry<'a, Key, Row>, now: &Stamp) -> &'a mut Row {
    support::ensure(e, now)
}
#[inline(never)]
fn insert(map: &mut L1Map<Address, Quote>, who: Address, v: Quote) -> Option<Quote> {
    support::insert(map, who, v)
}
#[inline(never)]
fn cooldown(map: &mut L1Map<Address, Stamp>, who: &Address, v: &Stamp) -> Option<Stamp> {
    support::cooldown(map, who, v)
}
#[inline(always)]
fn store(map: &mut L1Map<Address, Quote>, who: &Address, v: Quote) -> Option<Quote> {
    insert(map, *who, v)
}

mod risk {
    use super::*;
    use support::margin_tiers::TierStorage;
    pub fn tier(meta: &Meta, i: usize) -> Result<u8, Failure> {
        match meta.0.get(i % 10_000) {
            None => Err(Failure(Error::Unavailable(i))),
            Some(a) => {
                let t = support::resolve(meta, a.1).tiers;
                let tier = match t {
                    TierStorage::Flat(v) => v.front().map(|x| &x.1),
                    TierStorage::Tree(m) => m.first_key_value().map(|x| x.1),
                };
                Ok(tier.map_or(3u8, |t| t.leverage.get()))
            }
        }
    }
}
use risk::tier;

#[no_mangle]
pub fn submit(
    o: &mut Oracle,
    _unused: usize,
    now: &Stamp,
    who: &Address,
    quotes: Map<Key, u64>,
    meta: &Meta,
) {
    // Keep one ownership transfer of all four map words before dispatch.
    // The iterator acquires the contents and handles unwind cleanup.
    let quotes = ManuallyDrop::into_inner(ManuallyDrop::new(quotes));
    let iter = match quotes {
        Map::Small(v) => IntoIter::Small(v.into_iter()),
        Map::Tree(t) => IntoIter::Large(t.into_iter()),
    };
    for (k, px) in iter {
        // The policy and tier are queried but neither gates this insertion.
        // SAFETY: support.rs exports config with identical Rust types.
        let _p = unsafe { linked_config(&o.2, k) };
        if let Key::Perp(i, _) = k {
            let result = tier(meta, i);
            drop(result);
        }
        let row = ensure(entry(&mut o.0, k), now);
        store(&mut row.0, who, Quote(*now, px));
    }
    cooldown(&mut o.1, who, now);
}
fn main() {
    use std::hint::black_box;
    black_box(discard as *const ());
    black_box(entry as *const ());
    black_box(ensure as *const ());
    black_box(insert as *const ());
    black_box(cooldown as *const ());
    black_box(std::ptr::drop_in_place::<IntoIter<Key, u64>> as *const ());
    support::exercise(black_box(submit));
}
