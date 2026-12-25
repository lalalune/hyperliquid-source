// SPDX-License-Identifier: MIT
//! Local models for linked behavior checks.
#![allow(dead_code)]
use books::Key;
use node115_base::l1_map::{Entry, L1Map};
use node115_base::time::unix_millis;
use node115_base::time::NaiveDateTime as Stamp;
pub mod margin_resolver;
pub mod margin_tiers;
#[path = "config.rs"]
pub mod policy;
use margin_resolver::{Resolved, Store};
use policy::{Config, Policies};
pub type Address = [u8; 20];
#[repr(C)]
pub struct Asset(pub [u64; 3], pub u32, pub u32);
#[repr(C)]
// Only the leading Vec is read directly by submit. The following field is
// a local adapter for the independently reconstructed margin resolver.
pub struct Meta(pub Vec<Asset>, pub Store);
#[repr(C)]
pub struct Oracle(pub L1Map<Key, Row>, pub L1Map<Address, Stamp>, pub Policies);
#[repr(C)]
pub struct Row(pub L1Map<Address, Quote>, pub u64, pub u64, pub u64);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quote(pub Stamp, pub u64);
#[inline(never)]
#[no_mangle]
pub fn config(p: &Policies, key: Key) -> Config {
    let answer = policy::resolved(p, key);
    log(Event::Policy(token(key), policy::inspect(&answer)));
    answer
}
#[inline(never)]
#[no_mangle]
pub fn resolve(meta: &Meta, id: u32) -> Resolved<'_> {
    log(Event::Table(id));
    margin_resolver::resolve(&meta.1, id)
}
#[repr(u16)]
pub enum Error {
    Unavailable(usize) = 100,
    Other([u64; 14]),
}
#[inline(never)]
#[no_mangle]
pub fn discard(e: &mut Error) {
    if let Error::Unavailable(i) = e {
        log(Event::Discard(*i));
    }
}
#[inline(never)]
#[no_mangle]
pub fn entry(map: &mut L1Map<Key, Row>, key: Key) -> Entry<'_, Key, Row> {
    log(Event::Entry(token(key)));
    map.entry(key)
}
#[inline(never)]
#[no_mangle]
pub fn ensure<'a>(e: Entry<'a, Key, Row>, now: &Stamp) -> &'a mut Row {
    log(Event::Ensure(*now));
    e.or_insert_with(|| {
        Row(
            L1Map::new(),
            3000,
            unix_millis(now).max(31_536_000_000) / 3000,
            0,
        )
    })
}
#[inline(never)]
#[no_mangle]
pub fn insert(map: &mut L1Map<Address, Quote>, who: Address, v: Quote) -> Option<Quote> {
    log(Event::Write(who, v));
    map.insert(who, v)
}
#[inline(never)]
#[no_mangle]
pub fn cooldown(map: &mut L1Map<Address, Stamp>, who: &Address, v: &Stamp) -> Option<Stamp> {
    log(Event::Cooldown(*who, *v));
    map.insert(*who, *v)
}
mod allocator;
mod trials;
pub use trials::exercise;
use trials::{log, token, Event};
