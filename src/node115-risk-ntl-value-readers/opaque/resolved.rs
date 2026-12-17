//! Alternate boundary crate for the node #115 notional readers.
//! Keep the summary and reporter opaque while resolving GOT 0x64e5ae8.
#![forbid(unsafe_code)]

pub use boundaries::{report_invariant, user_summary, UserSummary};
use l1_shared::{nonce_set::EXPANDED_WINDOW_ADDRESSES as USERS, Address};

/// At 0x421a520 only the first eight members of the shared table bypass
/// the entry lookup. Compare in the order observed in the predicate FDE.
#[inline(never)]
pub fn address_predicate(user: &Address) -> bool {
    user == &USERS[0]
        || user == &USERS[2]
        || user == &USERS[3]
        || user == &USERS[6]
        || user == &USERS[1]
        || user == &USERS[4]
        || user == &USERS[5]
        || user == &USERS[7]
}
