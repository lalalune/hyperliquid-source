// SPDX-License-Identifier: MIT
//! Resolved predicate for the #115 side-margin build. Keep the diagnostic
//! boundary from the original sink while replacing its prefix-only stub.
#![forbid(unsafe_code)]

use l1_shared::{nonce_set::EXPANDED_WINDOW_ADDRESSES as KEYS, Address};
pub use diagnostics::{quantity_alert, ALERTS};

/// Only set A bypasses lookup. The wider nonce window also includes
/// eleven keys which still participate in margin accounting.
#[inline(never)]
pub fn reserved(user: &Address) -> bool {
    user == &KEYS[0]
        || user == &KEYS[2]
        || user == &KEYS[3]
        || user == &KEYS[6]
        || user == &KEYS[1]
        || user == &KEYS[4]
        || user == &KEYS[5]
        || user == &KEYS[7]
}
