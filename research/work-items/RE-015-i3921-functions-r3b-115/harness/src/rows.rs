//! Stand-in for the user row lookup 0x2a8a600.
use l1::*;

#[inline(never)]
pub fn row<'a>(state: &'a Exchange, user: &Address) -> &'a UserRow {
    state.users.get(user).unwrap_or(&ROW)
}
