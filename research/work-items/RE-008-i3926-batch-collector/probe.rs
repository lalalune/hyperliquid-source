// SPDX-License-Identifier: MIT
// Layouts adapted from RE-010-i11390-state-part-clones/harness/src/main.rs.
// All fields of the 72-byte proof are opaque. Nothing signs or verifies messages.
#![allow(dead_code)]
#[cfg(not(test))]
mod allocator;
use std::collections::VecDeque;
#[cfg(test)]
use std::collections::BTreeMap;
use std::hint::black_box;
#[cfg(test)]
use std::num::NonZeroI32;
use std::sync::Arc;
use types::*;
type Id = Hash;
type Incoming = VerifiedPayload<Signed, Vec<u8>>;
type Accepted = VerifiedPayload<Option<Signed>, Vec<u8>>;
#[repr(C)]
pub struct State {
    prefix: [u64; 65],
    known: Map<Id, Signed>,
    other: [u64; 20],
    floor: u64,
}
#[repr(u8)]
pub enum Error {
    Plain = 0,
    Both(Vec<u8>, Vec<u8>) = 16,
    Single(Vec<u8>) = 19,
    Message(Vec<u8>) = 32,
    Large([u64; 8]) = 45,
}
#[inline(never)]
fn find(rows: &VecDeque<(Id, Signed)>, k: &Id) -> Result<usize, usize> {
    rows.binary_search_by(|(key, _)| key.cmp(k))
}
#[inline(always)]
fn known(s: &State, k: Id) -> bool {
    match &s.known.store {
        Store::Small(v) => find(v, &k).is_ok(),
        Store::Large(t) => t.contains_key(&k),
    }
}
#[inline]
fn round(b: &Signed) -> u64 {
    match &b.block.justification {
        Justification::Quorum(q) => q.round,
        Justification::Timeout(t) => t.tc.round,
    }
}
#[inline(never)]
pub fn admit(b: Signed, context: &[u8; 6]) -> Result<Signed, Error> {
    let index = b.block.time.secs as usize;
    let status = context[index];
    #[cfg(test)]
    CALLED.with(|v| v.borrow_mut().push(index));
    match black_box(status) {
        255 => panic!("unexpected call"),
        0 => Ok(b),
        16 => Err(Error::Both(vec![0], vec![0])),
        19 => Err(Error::Single(vec![0])),
        32 => Err(Error::Message(vec![0])),
        _ => Err(Error::Plain),
    }
}
#[inline(never)]
pub fn batch(input: Vec<Incoming>, s: &State, context: &[u8; 6]) -> Vec<Accepted> {
    input
        .into_iter()
        .filter_map(
            |Incoming {
                 payload: block,
                 txs,
                 hash: id,
             }| {
                let accepted = if known(s, id) {
                    None
                } else {
                    if round(&block).saturating_add(1) < s.floor || known(s, id) {
                        return None;
                    }
                    Some(admit(block, context).ok()?)
                };
                Some(Accepted {
                    txs,
                    payload: accepted,
                    hash: id,
                })
            },
        )
        .collect()
}
const _: () = {
    assert!(size_of::<Incoming>() == 432);
    assert!(size_of::<Accepted>() == 432);
    assert!(size_of::<Error>() == 72);
    assert!(std::mem::offset_of!(State, known) == 520);
    assert!(std::mem::offset_of!(State, floor) == 712);
    assert!(std::mem::offset_of!(Incoming, txs) == 376);
    assert!(std::mem::offset_of!(Accepted, payload) == 24);
    assert!(std::mem::offset_of!(Accepted, txs) == 0);
    assert!(std::mem::offset_of!(Accepted, hash) == 400);
    assert!(std::mem::offset_of!((Id, Arc<Vec<u8>>), 1) == 32);
};
#[cfg(not(test))]
fn main() {
    black_box((batch as *const (), admit as *const ()));
}

#[cfg(test)]
thread_local! {static CALLED:std::cell::RefCell<Vec<usize>>=const {std::cell::RefCell::new(Vec::new())};}
#[cfg(test)]
mod tests;
