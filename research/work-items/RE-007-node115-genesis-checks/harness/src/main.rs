// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Checks on the genesis of a spot token (node #115, risk). Compiled for comparison only, never executed.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod l1_map;
use l1_map::L1Map;
use std::collections::BTreeSet;
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
#[repr(C)]
pub struct Genesis { pub users: L1Map<Address, u64>, pub tokens: L1Map<u64, u64>, pub blacklist: BTreeSet<Address> }
#[repr(C)]
pub struct Spot { pub head: [u64; 158], pub geneses: L1Map<u64, Genesis> }
/// Refusal with a two-byte tag; only the variant with a text is built here.
#[allow(dead_code)]
#[repr(u16)]
pub enum RiskError { First = 0, Spot(&'static str) = 0xee, Last = 0x1a1 }
/// Row of 0x30 bytes.
#[repr(C)]
pub struct UserWei { pub user: Address, pub wei: String }
#[repr(C)]
pub struct TokenWei { pub token: u64, pub wei: String }

impl Spot {
    /// 0x3bfa400: a deployer may change either balances or the blacklist, and may not give balances to blacklisted users.
    #[inline(never)]
    pub fn check_genesis_update(&self, token: u64, users: &[UserWei], tokens: &[TokenWei], blacklist: Option<&Vec<(Address, bool)>>) -> Result<(), RiskError> {
        if let Some(changes) = blacklist {
            if changes.len() > 1000 { return Err(RiskError::Spot("blacklist users to update exceeds 1000")) }
            if !users.is_empty() || !tokens.is_empty() {
                return Err(RiskError::Spot("cannot update blacklist users when either user_and_wei or existing_token_and_wei is non-empty"))
            }
        } else {
            let blacklisted = match self.geneses.get(&token) { Some(genesis) => genesis.blacklist.clone(), None => BTreeSet::new() };
            for row in users {
                let user = row.user;
                if blacklisted.contains(&user) { return Err(RiskError::Spot(LISTED)) }
            }
        }
        Ok(())
    }
}
const LISTED: &str = "cannot update token genesis balance for blacklisted user(s), either remove blacklisted user(s) from user_and_wei or remove the relevant user(s) from the blacklist";

/// Build device: second user of the set's owning iterator, so that its step stays a call and the drop of the set is inlined.
#[inline(never)]
pub fn last(set: BTreeSet<Address>) -> Option<Address> { let mut last = None; for a in set { last = Some(a); } last }

fn main() {
    L1Map::<u64, Genesis>::keep();
    black_box(Spot::check_genesis_update as fn(&Spot, u64, &[UserWei], &[TokenWei], Option<&Vec<(Address, bool)>>) -> Result<(), RiskError>);
    black_box(last(black_box(BTreeSet::new())));
}
