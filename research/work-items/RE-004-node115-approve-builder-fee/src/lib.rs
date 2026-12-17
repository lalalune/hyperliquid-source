//! Builder fee approval of node #115, 0x3c1a510. Names are inferred.
#![forbid(unsafe_code)]
pub mod l1_map;
#[cfg(test)]
mod tests;

use indexmap::{IndexMap, map::Entry};
use l1_map::L1Map;
use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);

impl Hash for Address {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}

pub type Users = IndexMap<Address, UserFees>;

/// Only `builders` is used here. The other fields fix its place and the row size.
#[derive(Default)]
#[repr(C)]
pub struct UserFees {
    before: [u64; 16],
    pub builders: L1Map<Address, u64>,
    after: [u64; 8],
}

#[repr(C)]
pub struct FeeTracker {
    before: [u64; 22],
    pub users: Users,
}

/// `First` and `Last` fix the tag range, size and alignment, so that success is 0x1a2.
#[repr(u16)]
pub enum Failure {
    First = 0,
    TooManyBuilders = 0x13c,
    Last(u128, [u64; 10]) = 0x1a1,
}

#[inline(never)]
fn or_default(entry: Entry<'_, Address, UserFees>) -> &mut UserFees {
    entry.or_default()
}

/// Store the fee a user allows a builder to charge. Zero withdraws the approval.
/// The limit is checked before the key, so a user with 11 builders can only remove.
pub fn approve_builder_fee(
    tracker: &mut FeeTracker,
    user: &Address,
    builder: &Address,
    fee: u64,
) -> Result<(), Failure> {
    let builders = &mut or_default(tracker.users.entry(*user)).builders;
    if fee == 0 {
        builders.remove(builder);
        return Ok(());
    }
    if builders.len() > 10 {
        return Err(Failure::TooManyBuilders);
    }
    builders.insert(*builder, fee);
    Ok(())
}

/// Second users of the two maps. They keep the shared helpers out of line.
pub fn entry_of(users: &mut Users, user: Address) -> Entry<'_, Address, UserFees> {
    users.entry(user)
}

pub fn remove_user(users: &mut Users, user: &Address) -> bool {
    users.swap_remove(user).is_some()
}

pub fn set(tree: &mut BTreeMap<Address, u64>, user: Address, value: u64) {
    tree.entry(user).or_insert(value);
}
