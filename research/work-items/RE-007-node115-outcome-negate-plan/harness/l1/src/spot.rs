//! Spot balances of the users.
use crate::qtys::Wei;
use indexmap::IndexMap;
use std::collections::{BTreeMap, VecDeque};
use std::sync::LazyLock;

pub type User = [u8; 20];

/// Ordered rows: a ring while there are few, a tree otherwise.
pub enum Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
impl<K, V> Default for Map<K, V> { fn default() -> Self { Self::Small(VecDeque::new()) } }
impl<K: Ord, V> Map<K, V> {
    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(v) => v.binary_search_by(|(k, _)| k.cmp(key)).ok().and_then(|i| v.get(i)).map(|(_, value)| value),
            Self::Large(m) => m.get(key),
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct Balance { pub total: Wei, pub hold: Wei, pub entry: u64 }

#[repr(C)]
#[derive(Default)]
pub struct SpotUser { pub balances: Map<u64, Balance>, pub rest: [u64; 6] }

static EMPTY: LazyLock<SpotUser> = LazyLock::new(SpotUser::default);

impl SpotUser {
    pub fn balance(&self, token: u64) -> Balance { self.balances.get(&token).copied().unwrap_or_default() }
}

#[repr(C)]
pub struct Spot { pub head: [u64; 2], pub decimals: ext::Decimals, gap: [u64; 0x66], pub users: IndexMap<User, SpotUser> }
const _: () = assert!(std::mem::offset_of!(Spot, users) == 0x370 && std::mem::offset_of!(Spot, decimals) == 0x10);

impl Spot {
    #[inline]
    fn user(&self, user: &User) -> &SpotUser { self.users.get(user).unwrap_or(&EMPTY) }
    /// Free balance. `inline(always)` is a build device: this harness has fewer users than the node.
    #[inline(always)]
    fn free_of(&self, user: User, token: u64) -> Wei { let b = self.user(&user).balance(token); b.total - b.hold }
}

use crate::outcome::*;
impl Registry {
    #[inline]
    fn question(&self, id: u64) -> Option<&Question> { self.questions.get(&id) }
    #[inline]
    fn outcome(&self, id: u64) -> Option<&Outcome> { self.outcomes.get(&id) }
    /// Not a node function: a second user of the lookups, so that rustc keeps them apart as in the node.
    #[inline(never)]
    pub fn negate_filtered(&self, user: User, question: u64, outcome: u64, amount: &String, spot: &Spot) -> Result<Negate, u8> {
        let q = self.question(question).ok_or(8)?;
        if q.fallback == outcome { return Err(5); }
        if !q.outcomes().any(|o| o == outcome) { return Err(4); }
        let token = self.outcome(outcome).ok_or(8)?.token1;
        let amount = Wei(ext::parse_amount(&spot.decimals, token, amount).map_err(|_| 1)?);
        if spot.free_of(user, token) < amount { return Err(3); }
        let mut legs = Vec::new();
        for other in q.outcomes().filter(|&o| o != outcome) {
            let token = self.outcome(other).ok_or(8)?.token0;
            legs.push((other, token));
        }
        Ok(Negate { legs, outcome, amount, token })
    }

    /// Plan of the user action that negates an outcome: one unit of the outcome's second token gives one unit of the first token
    /// of every other outcome of the question. Codes: 1 amount text, 3 balance, 4 not in the question, 5 the fallback, 8 unknown id.
    #[inline(never)]
    pub fn negate(&self, user: User, question: u64, outcome: u64, amount: &String, spot: &Spot) -> Result<Negate, u8> {
        let q = self.question(question).ok_or(8)?;
        if q.fallback == outcome { return Err(5); }
        if !q.outcomes().any(|o| o == outcome) { return Err(4); }
        let token = self.outcome(outcome).ok_or(8)?.token1;
        let amount = Wei(ext::parse_amount(&spot.decimals, token, amount).map_err(|_| 1)?);
        if spot.free_of(user, token) < amount { return Err(3); }
        let mut legs = Vec::new();
        for other in q.outcomes() {
            if other == outcome { continue; }
            let token = self.outcome(other).ok_or(8)?.token0;
            legs.push((other, token));
        }
        Ok(Negate { legs, outcome, amount, token })
    }
}
