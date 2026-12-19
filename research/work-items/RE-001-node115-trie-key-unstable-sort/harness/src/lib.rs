//! Unstable sorts of 64-byte rows keyed by their first 32 bytes (project-authored, MIT).
//!
//! #115 sorts such rows with a memcmp of the 32-byte key before it feeds them to an alloy-trie
//! HashBuilder (caller 0x144b500). The row type here is a layout-equivalent stand-in: the sort
//! body does not depend on what the second 32 bytes hold. `by` and `key` are two users of the
//! same sort code; with both in the crate and two codegen units, the pivot helper stays local to
//! the quicksort unit as in #115.
pub type K = [u8; 32];
pub type E = (K, [u8; 32]);
#[inline(never)]
pub fn by(v: &mut [E]) { v.sort_unstable_by(|a, b| a.0.cmp(&b.0)); }
#[inline(never)]
pub fn key(v: &mut [(K, [u64; 4])]) { v.sort_unstable_by_key(|e| e.0); }
