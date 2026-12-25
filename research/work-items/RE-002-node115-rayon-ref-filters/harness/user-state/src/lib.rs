//! The user row in a crate of its own.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);
/// A user of the vector growth for user rows in this crate: `RawVec::grow_one` is `#[inline(never)]` and then shared with the crates above.
#[inline(never)]
pub fn push_user(v: &mut Vec<User>, x: User) { v.push(x) }
