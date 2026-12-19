//! Vec::extend of book events from two optional payloads (node 115, 0x233c970), its fold 0x2b7f4e0
//! and the iterator drop 0x2308300. Copied from RE-006-node115-event-chain-extend plus one build device.
//! Observed: the iterator is 0x130 bytes, two halves of 0x98 bytes whose first
//! word carries the niche (0x8000000000000003 empty item, ...04 spent half);
//! events are 0x2c8 bytes and the payload becomes variant 7 at +8. The payload
//! drop (0x230e2d0) shows a String variant, two unit variants and a variant
//! with two Strings and two 0x18-byte maps whose drop can unwind.
//! Stand-ins: the names, the map key/value types, the other event variants,
//! consume() and the caller.
#![allow(dead_code)]
use std::hint::black_box;

use std::collections::BTreeMap;
pub enum X {
    A { s0: String, a: u64, s1: String, b: u64, s2: String, s3: String, r: [u64; 5] },
    B,
    C { s0: String, s1: String, m0: BTreeMap<u64, String>, m1: BTreeMap<u64, String> },
    D,
}

pub enum Event {
    E0(u64), E1(u64), E2(u64), E3(u64), E4(u64), E5(u64), E6(u64),
    V7(X),
    Big([u64; 88]),
}

#[inline(never)]
fn consume(v: Vec<Event>, ctx: &mut u64) {
    *ctx += v.len() as u64;
    black_box(v);
}

#[inline(never)]
fn emit<I: Iterator<Item = Event>>(ctx: &mut u64, it: I) {
    let mut v = Vec::new();
    v.extend(it);
    consume(v, ctx);
}

#[global_allocator]
static G: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let mut c = 0u64;
    let a: Option<X> = black_box(None);
    let b: Option<X> = black_box(None);
    emit(&mut c, a.into_iter().chain(b).map(Event::V7));
    let a2: Option<X> = black_box(None);
    let b2: Option<X> = black_box(None);
    // Build device: a second user of the payload drop in the Chain unit (see README).
    a2.into_iter().chain(b2).for_each(drop);
    black_box(c);
}
