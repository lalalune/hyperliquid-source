//! Build device: further users of the helpers, so that they stay functions.
use crate::users::User;
use errm::Error;
use std::collections::BTreeSet;
#[inline(never)]
pub fn insert(set: &mut BTreeSet<User>, user: User) -> bool { set.insert(user) }
#[inline(never)]
pub fn replace(set: &mut BTreeSet<User>, user: User) -> Option<User> { set.replace(user) }
#[inline(never)]
pub fn take(set: BTreeSet<User>) -> u64 { let mut n = 0; for x in set { n += x.0[0] as u64; } n }
#[inline(never)]
pub fn end_set(set: BTreeSet<User>) { drop(set) }
#[inline(never)]
pub fn end_error(e: Error) { drop(e) }
pub fn end_error_place() -> unsafe fn(*mut Error) { core::ptr::drop_in_place::<Error> }
