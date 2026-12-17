//! Staking tier discount selector at #115 0x3c154d0.
use super::referral_volume::{TokenVolume, TokenVolumes};
use std::collections::{btree_map, vec_deque};
use super::volume_fold::report_overflow;
use std::collections::HashMap;

type Address = [u8; 20];

const SYSTEM_FF: Address = [0xff; 20];
const SYSTEM_FE: Address = [0xfe; 20];

#[repr(C)]
pub struct StakeUser {
    pub tag: u32,
    gap0: [u32; 9],
    pub staked: f64,
    gap1: [u64; 9],
    pub multiplier: f64,
    gap2: [u64; 4],
    pub volumes: TokenVolumes,
    between: u32,
    pub referred: bool,
}

#[repr(C)]
pub struct StakeTracker {
    before: [u64; 6],
    pub tiers: Vec<(f64, f64)>,
    middle: [u64; 13],
    pub users: HashMap<Address, StakeUser>,
}

#[inline(never)]
fn lookup<'a>(users: &'a HashMap<Address, StakeUser>, address: &Address) -> Option<&'a StakeUser> {
    users.get(address)
}

fn tier(tiers: &[(f64, f64)], x: f64) -> Option<f64> {
    let mut cur = tiers.first()?;
    if cur.0 > x {
        return None;
    }
    for t in &tiers[1..] {
        if t.0 > x {
            break;
        }
        cur = t;
    }
    Some(cur.1)
}

enum Entries<'a> {
    Deque(vec_deque::Iter<'a, (u64, TokenVolume)>),
    Tree(btree_map::Iter<'a, u64, TokenVolume>),
}

/// Same iterator boundary as the referral selector at 0x3c17390.
struct Rows<'a>(Entries<'a>);
impl<'a> Iterator for Rows<'a> {
    type Item = (&'a u64, &'a TokenVolume);
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}

impl<'a> Iterator for Entries<'a> {
    type Item = (&'a u64, &'a TokenVolume);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Deque(d) => d.next().map(|(key, value)| (key, value)),
            Self::Tree(t) => t.next(),
        }
    }
}

fn rows(v: &TokenVolumes) -> Rows<'_> {
    Rows(match v {
        TokenVolumes::Deque(d) => Entries::Deque(d.iter()),
        TokenVolumes::Tree(t) => Entries::Tree(t.iter()),
    })
}

impl StakeUser {
    fn volume_total(&self) -> u64 {
        let mut total = 0u64;
        for (_, value) in rows(&self.volumes) {
            total = match total.checked_add(value.cumulative) {
                Some(sum) => sum,
                None => {
                    report_overflow(0);
                    total.saturating_add(value.cumulative)
                }
            };
        }
        total
    }
}

impl StakeTracker {
    pub fn discount(&self, address: &Address, other: &Address, skip: u8) -> Option<f64> {
        if skip != 0 {
            return None;
        }
        let own = if *address == SYSTEM_FF || *address == SYSTEM_FE {
            0.0
        } else {
            match lookup(&self.users, address) {
                Some(u) if u.tag == 1 => u.staked,
                _ => 0.0,
            }
        };
        let rate = tier(&self.tiers, own)?;
        if rate == 0.0 {
            return None;
        }
        let (staked, mult) = match lookup(&self.users, other) {
            None => (0.0, 1.0),
            Some(u) => {
                let _total = u.volume_total();
                if u.tag == 1 {
                    (u.staked, u.multiplier)
                } else {
                    (0.0, 1.0)
                }
            }
        };
        let other_rate = tier(&self.tiers, staked).unwrap_or(0.0);
        Some((rate - other_rate).max(0.0) * mult)
    }
}
