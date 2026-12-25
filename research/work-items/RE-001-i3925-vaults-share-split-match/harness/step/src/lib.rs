//! One step over the child vaults of a vault.
#![forbid(unsafe_code)]
use p01wg_base::User;
use std::collections::btree_set::Iter;

pub fn next_child<'a>(children: &mut Iter<'a, User>) -> Option<&'a User> {
    children.next()
}
