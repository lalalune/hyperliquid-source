//! Role of a user (node 0x2b7cdb0) and the text answer about a coin of a user (node 0x2b7ca30).
use sampler::{ActionError, user::*};
use crate::defaults::{dex_of, effective, tier};
use std::hint::black_box;

pub enum Role {
    Missing,
    User,
    Agent(Address),
    Vault,
    SubAccount(Address),
}

#[inline(never)]
pub fn role(chain: &Ledger, user: Address) -> Role {
    if let Some(owner) = chain.owner(user) {
        Role::Agent(owner)
    } else if chain.is_vault(user) {
        Role::Vault
    } else if let Some(master) = chain.master(user) {
        Role::SubAccount(master)
    } else if chain.users.contains_key(&user) { Role::User } else { Role::Missing }
}

#[inline(never)]
pub fn answer(chain: &Ledger, coin: &String, user: &Address) -> Result<String, ActionError> {
    let asset = sampler::perp_asset(&chain.dexes, coin)?;
    let index = asset / 10000;
    let dex = dex_of(chain, index);
    let key = effective(user);
    let tier = tier(chain, key, index, false);
    Ok(describe(dex, asset, user, Some(tier)))
}

/// Another caller, so that the tier lookup stays out of line.
#[inline(never)]
pub fn other_tier(l: &Ledger, k: &Address) -> u64 {
    tier(l, *k, black_box(3), black_box(true))
}

/// Further owners of an error in this unit, so that its release stays out of line.
#[inline(never)]
pub fn refuse(a: sampler::ActionError, b: sampler::ActionError) {
    std::hint::black_box(&a);
    std::hint::black_box(&b);
}

/// Further users of the maps, so that their hash and lookup stay out of line.
#[inline(never)]
pub fn more(l: &mut Ledger, k: &Address) -> usize {
    l.users.insert(*k, std::hint::black_box([0; 8]));
    l.sub_account_to_master.insert(*k, std::hint::black_box(Address([0; 20])));
    std::hint::black_box(l.users.swap_remove(k));
    l.users.get_index_of(k).unwrap_or(1) + l.sub_account_to_master.get_index_of(k).unwrap_or(2)
}

/// Further users of the char searcher in this unit keep `CharSearcher::next_match` out of line, as in the node (0x43cd290).
#[inline(never)]
pub fn other_colon_searches(a: &str, b: &str, c: &str) -> usize {
    a.find(':').unwrap_or(1) + b.find(':').unwrap_or(2) + c.find(':').unwrap_or(3)
}
