// SPDX-License-Identifier: MIT
//! #115 payout and tracking contracts. Adapted from RE-004-spot-recipient-115
//! and RE-007-risk-spot-debit. The internal map value type is a layout model.
#![allow(dead_code)]
#[path = "tm.rs"]
pub mod map;
use map::L1Map;
use std::collections::BTreeSet;
use std::mem::MaybeUninit;

pub type Address = [u8; 20];
pub type Tracker = L1Map<Address, BTreeSet<u64>>;

#[inline(never)]
pub fn track(m: &mut Tracker, user: Address, token: u64) {
    m.entry(user).or_default().insert(token);
}

#[repr(C)]
pub struct Token {
    pub prefix: [u64; 35],
    pub rate: u64,
    pub data: [u8; 34],
    pub address: Option<Address>,
}

#[repr(C)]
pub struct Meta {
    pub spots: Vec<[u64; 4]>,
    pub tokens: Vec<Token>,
    pub other: [u8; 0x2e8 - 0x30],
    pub classes: L1Map<usize, bool>,
}

#[repr(C)]
pub struct Credit {
    pub address: Address,
    pub amount: u64,
}

// At 0x3d4eb3f the producer writes a whole word even on absence.
// Only an actual credit initializes the 32-byte payload.
#[repr(C)]
pub struct Payout {
    tag: u64,
    payload: MaybeUninit<Credit>,
}

impl Payout {
    #[inline(always)]
    pub fn credit(&self) -> Option<&Credit> {
        if self.tag as u32 == 1 {
            // SAFETY: Both fields are private and recipient initializes the
            // payload before constructing the only value with tag 1.
            Some(unsafe { self.payload.assume_init_ref() })
        } else {
            None
        }
    }
}

fn payout(rate: f64, amount: u64) -> u64 {
    let fraction = rate / 100000.0;
    if fraction <= 1.01 {
        let x = fraction * amount as f64;
        (if !(x < f64::INFINITY) {
            0.0
        } else if x > u64::MAX as f64 {
            u64::MAX as f64
        } else {
            x
        }) as u64
    } else {
        0
    }
}

#[unsafe(no_mangle)]
pub fn recipient(m: &Meta, token: usize, amount: u64) -> Payout {
    let row = m.token(token);
    let credit = row.address.map(|address| {
        let key = token;
        let found = match &m.classes {
            L1Map::Large(t) => t.contains_key(&key),
            L1Map::Small(q) => q
                .binary_search_by(|(k, _)| k.cmp(&key))
                .ok()
                .and_then(|i| q.get(i))
                .is_some(),
        };
        let rate = match (found, row.rate) {
            (true, 0) => Some(0.0),
            (true, _) => None,
            (false, n) => Some(n as f64),
        };
        Credit {
            address,
            amount: rate.map_or(0, |r| payout(r, amount)),
        }
    });
    let mut out = Payout {
        tag: 0,
        payload: MaybeUninit::uninit(),
    };
    out.tag = match credit {
        Some(c) => {
            out.payload.write(c);
            1
        }
        None => 0,
    };
    out
}

impl Meta {
    // Keep the observed spot_meta.rs:119:33 diagnostic in this probe.
    #[inline]
    fn token(&self, row_id: usize) -> &Token {
        self.tokens.get(row_id).unwrap()
    }
}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
