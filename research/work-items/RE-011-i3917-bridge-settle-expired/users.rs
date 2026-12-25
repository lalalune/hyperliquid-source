//! Other users of the same library functions. They are not part of the node and
//! get no credit. They keep those functions out of line and set the size of the
//! codegen units.
use super::*;
use std::hash::{BuildHasher, Hasher, RandomState};

pub mod validators {
    use super::*;

    #[unsafe(no_mangle)]
    pub fn remove(map: &mut IndexMap<Address, Validator>, address: &Address) -> bool {
        map.swap_remove(address).is_some()
    }
    #[unsafe(no_mangle)]
    pub fn insert(map: &mut IndexMap<Address, Validator>, address: Address, validator: Validator) {
        map.insert(address, validator);
    }
    #[unsafe(no_mangle)]
    pub fn known(map: &IndexMap<Address, Validator>, address: &Address) -> bool {
        map.contains_key(address)
    }
    #[unsafe(no_mangle)]
    pub fn pending(map: &IndexMap<Address, Validator>, address: &Address) -> u64 {
        map.get(address).map_or(0, |validator| validator.pending)
    }
}

pub mod voters {
    use super::*;

    #[unsafe(no_mangle)]
    pub fn each(voters: BTreeSet<Address>, visit: fn(Address)) {
        for address in voters {
            visit(address)
        }
    }
}

pub mod hashes {
    use super::*;

    #[unsafe(no_mangle)]
    pub fn one(state: &RandomState, bytes: &[u8; 32]) -> u64 {
        let mut hasher = state.build_hasher();
        hasher.write(bytes);
        hasher.finish()
    }
    #[unsafe(no_mangle)]
    pub fn two(state: &RandomState, bytes: &[u8]) -> u64 {
        let mut hasher = state.build_hasher();
        hasher.write(bytes);
        hasher.write(bytes);
        hasher.finish()
    }
}

pub mod rows {
    use super::*;

    #[unsafe(no_mangle)]
    pub fn has_claim(rows: &L1Map<Claim, Voters>, claim: &Claim) -> bool {
        rows.get(claim).is_some()
    }
    #[unsafe(no_mangle)]
    pub fn claim_info(rows: &L1Map<Claim, Voters>, claim: &Claim) -> u64 {
        rows.get(claim).map_or(7, |row| row.info[0])
    }
    #[unsafe(no_mangle)]
    pub fn all_users(users: &L1Map<Address, ()>) -> Users {
        users.keys().cloned().collect()
    }
    #[unsafe(no_mangle)]
    pub fn drop_votes(votes: Votes) {
        drop(votes)
    }
    #[unsafe(no_mangle)]
    pub fn drop_claims(rows: L1Map<Claim, Voters>) {
        drop(rows)
    }
    #[unsafe(no_mangle)]
    pub fn not_in(a: &Users, b: &Users) -> Vec<Address> {
        a.iter().cloned().filter(|user| !b.contains(user)).collect()
    }
    #[unsafe(no_mangle)]
    pub fn drop_users(users: Users) {
        drop(users)
    }
    #[unsafe(no_mangle)]
    pub fn to_vec(users: Users) -> Vec<Address> {
        users.into_iter().collect()
    }
}

pub mod tree {
    use super::*;

    #[unsafe(no_mangle)]
    pub fn row_info(rows: &std::collections::BTreeMap<Claim, Voters>, claim: &Claim) -> u64 {
        rows.get_key_value(claim).map_or(3, |row| row.1.info[1])
    }
}

pub mod absent {
    use super::*;

    #[unsafe(no_mangle)]
    pub fn absent(tracker: &Tracker, voted: &Users, validators: &&Users) -> Option<Vec<Address>> {
        votes::missing(tracker, voted, validators)
    }
}

pub mod due {
    use super::*;

    #[unsafe(no_mangle)]
    pub fn next_due(bridge: &mut Bridge, now: &Time) -> Option<(Time, Event)> {
        steps::pop_expired(&mut bridge.queue, &bridge.delay, now)
    }
    #[unsafe(no_mangle)]
    pub fn drain_due(bridge: &mut Bridge, now: &Time) {
        while let Some(event) = steps::pop_expired(&mut bridge.queue, &bridge.delay, now) {
            bridge.last = event.0;
        }
    }
}

pub mod mixing {
    mixers! {
        mix_b0 0 3 1,
        mix_b1 1 5 2,
    }
}
