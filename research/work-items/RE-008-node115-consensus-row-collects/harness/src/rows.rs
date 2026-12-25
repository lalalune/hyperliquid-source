//! Row collectors of the validator set and of the vote store.
use base::l1_map::{Entry, L1Map};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use std::sync::Arc;

pub type Address = [u8; 20];
pub type Hash = [u8; 32];

/// 0x234c640: gives every address of an owned set the same value.
#[inline(never)]
pub fn with_value(users: BTreeSet<Address>, value: &u64) -> Vec<(Address, u64)> {
    users.into_iter().map(|user| (user, *value)).collect()
}

fn free_stake<'a>(jailed: &'a BTreeSet<Address>) -> impl FnMut((&'a Address, &'a u64)) -> Option<(Address, u64)> {
    move |(user, stake)| if jailed.contains(user) { None } else { Some((*user, *stake)) }
}

/// 0x5b7fca0: stakes of the users that are not jailed.
#[inline(never)]
pub fn unjailed(stakes: &L1Map<Address, u64>, jailed: &BTreeSet<Address>) -> Vec<(Address, u64)> {
    stakes.iter().filter_map(free_stake(jailed)).collect()
}

/// A second user of the search, so that it stays a function of its own (0x543ec80).
#[inline(never)]
pub fn first_unjailed(stakes: &L1Map<Address, u64>, jailed: &BTreeSet<Address>) -> Option<(Address, u64)> {
    let mut free = free_stake(jailed);
    stakes.iter().find_map(&mut free)
}

/// 0x5acc6d0: hashes with their blocks.
#[inline(never)]
pub fn with_blocks(hashes: &[Hash], blocks: Vec<Arc<Block>>) -> Vec<(Hash, Arc<Block>)> {
    hashes.iter().copied().zip(blocks).collect()
}

pub struct Block(pub Vec<u64>);

/// 0x5acbdf0: three times the stake of every member of a set.
#[inline(never)]
pub fn weighted(rows: &[(Address, u64)], members: &BTreeSet<Address>) -> Vec<(u64, Address)> {
    rows.iter().filter_map(|(user, stake)| members.contains(user).then(|| (stake.saturating_mul(3), *user))).collect()
}

pub struct Votes(BTreeMap<Hash, [u64; 8]>);

impl Votes {
    /// 0x2e1f740
    #[inline(never)]
    fn lookup(&self, hash: Hash) -> Option<&[u64; 8]> {
        black_box(&hash);
        black_box(self.0.values().next())
    }

    /// 0x2383660: hashes without a vote.
    #[inline(never)]
    pub fn missing<'a>(&self, hashes: &'a [Hash]) -> Vec<&'a Hash> {
        hashes.iter().filter(|hash| self.lookup(**hash).is_none()).collect()
    }
}

/// State of one round: first contact times per validator.
#[repr(C)]
pub struct Round {
    times: L1Map<Address, DateTime<Utc>>,
    other: u64,
    tail: u32,
    kind: u32,
}

#[repr(C)]
pub struct Message {
    head: [u64; 9],
    round: u64,
    sender: Address,
    gap: [u32; 5],
    kind: u32,
}

#[repr(C)]
pub struct Tracker {
    head: [u64; 33],
    rounds: L1Map<u64, Round>,
}

impl Tracker {
    /// 0x5a72360: notes when a validator was first heard for a round.
    #[inline(never)]
    pub fn heard(&mut self, message: &Message) {
        let Message { sender, kind, round, .. } = *message;
        if let Some(round) = self.rounds.get_mut(&round) {
            if kind == round.kind {
                match round.times.entry(sender) {
                    Entry::Occupied(_) => {}
                    Entry::Vacant(entry) => {
                        entry.insert_entry(Utc::now()).into_mut();
                    }
                }
            }
        }
    }
}
