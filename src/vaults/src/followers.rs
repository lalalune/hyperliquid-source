//! Binary-verified node #115 vault follower routines from `l1/src/vault/mod.rs`:
//! - `Vault::follower_equity_projection` (`0x44ab020..0x44ab49b`, 1,147 B)
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

use std::collections::{BTreeMap, VecDeque};

use crate::lifecycle::aggregate_vault_equity;
use crate::{finite_clamp_i64, Address};

/// Two-form follower map matching node #115's niche-discriminated enum at `vault + 0x50`:
/// sorted `VecDeque` when `[vault + 0x50] != i64::MIN`, `BTreeMap` otherwise.
#[derive(Clone, Debug, PartialEq)]
pub enum FollowerMap<V> {
    Small(VecDeque<(Address, V)>),
    Large(BTreeMap<Address, V>),
}

impl<V> FollowerMap<V> {
    /// Looks up `user` in either the sorted `VecDeque` (`0x45578e0`) or the `BTreeMap`.
    pub fn get(&self, user: &Address) -> Option<&V> {
        match self {
            Self::Small(entries) => entries
                .binary_search_by(|(key, _)| key.cmp(user))
                .ok()
                .and_then(|idx| entries.get(idx))
                .map(|(_, value)| value),
            Self::Large(map) => map.get(user),
        }
    }
}

/// Follower record fields read by node #115 follower queries.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FollowerState {
    /// Follower's share fraction at offset `+0x00` of the 48-byte record.
    pub share: f64,
}

/// Reconstructs `Vault::follower_equity_projection` (`0x44ab020..0x44ab49b`).
///
/// - If `user` is not in `followers`, returns `(0, 0)` without calling `equity_of`.
/// - Otherwise computes the vault's equity via [`aggregate_vault_equity`] (the vault's
///   own address at `+0x8c` plus every child address when `vault_tag == 2`, with
///   saturating signed addition and overflow counting).
/// - Multiplies `follower.share * (equity as f64)`, maps non-finite products to `0`,
///   clamps/truncates to `i64`, and clamps negative values to `0`.
pub fn follower_equity_projection<E>(
    followers: &FollowerMap<FollowerState>,
    user: &Address,
    vault: Address,
    vault_tag: u32,
    child_vaults: &[Address],
    equity_of: E,
) -> (i64, usize)
where
    E: FnMut(Address) -> i64,
{
    let Some(follower) = followers.get(user) else {
        return (0, 0);
    };
    let (equity, overflows) = aggregate_vault_equity(vault, vault_tag, child_vaults, equity_of);
    let projected = finite_clamp_i64(follower.share * (equity as f64)).max(0);
    (projected, overflows)
}
