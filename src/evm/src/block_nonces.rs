//! The per-block nonce record of the node #115 HyperEVM block builders `0x29a6b90`, `0x5601e50` and
//! `0x5605ee0`, and its hand-off to the transaction pool of the other block lane.
//!
//! Evidence and interpreted blocks: `research/work-items/RE-011-i3918-builder-nonce-prune`.
//!
//! - At entry each builder takes the whole pool of its own lane (state `+0x2240` small, `+0x25f0` big in
//!   `0x29a6b90`) and leaves an empty pool in its place; the block's transactions come from that pool.
//! - For every transaction revm accepts (any `Ok` result: success, revert or halt; an `Err` result loops
//!   back without it), the builder inserts `sender -> tx.nonce` into an `L1Map<[u8; 20], u64>`
//!   (`0x2dc89a0` / `0x4ddab60`, `L1Map::insert`): a later transaction of the same sender replaces the value,
//!   whether it is higher or lower.
//! - After the loop the map goes through GOT `0x64e6e68` to the pool prune `0x42114e0` of the *other* lane's
//!   pool. The prune (`RE-001-node115-evm-pool-prune`) keeps, per listed sender, only the pooled
//!   transactions whose nonce is strictly above the recorded one, drops the sender when none remain, and
//!   lowers the pool's count by the number removed, saturating at zero.

use std::collections::BTreeMap;

use crate::system::EvmBlockKind;
use crate::Address;

/// `sender -> nonce of the sender's last accepted transaction in the block`. `L1Map` iterates in key
/// order in both of its forms, as a `BTreeMap` does.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IncludedNonces(BTreeMap<Address, u64>);

impl IncludedNonces {
    pub fn new() -> Self {
        Self::default()
    }

    /// One accepted transaction (`0x29a8127`): the last write wins; the previous value is discarded.
    pub fn record(&mut self, sender: Address, nonce: u64) {
        self.0.insert(sender, nonce);
    }

    pub fn get(&self, sender: &Address) -> Option<u64> {
        self.0.get(sender).copied()
    }

    pub fn as_map(&self) -> &BTreeMap<Address, u64> {
        &self.0
    }
}

/// Which pool a builder takes its transactions from, and which pool it prunes afterwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolRoles {
    pub taken: EvmBlockKind,
    pub pruned: EvmBlockKind,
}

/// `0x29a6ca5..0x29a6cb8` (take) and `0x29a89bc..0x29a89c7` (prune): the lane's own pool is taken, the
/// other lane's pool is pruned.
pub fn pool_roles(kind: EvmBlockKind) -> PoolRoles {
    match kind {
        EvmBlockKind::Small => PoolRoles { taken: EvmBlockKind::Small, pruned: EvmBlockKind::Big },
        EvmBlockKind::Big => PoolRoles { taken: EvmBlockKind::Big, pruned: EvmBlockKind::Small },
    }
}

/// A pooled transaction as far as the prune reads it.
pub trait PooledNonce {
    fn nonce(&self) -> u64;
}

/// One lane's pool: transactions per sender, and the pool's count at `+0x20`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmPool<T> {
    pub by_sender: BTreeMap<Address, Vec<T>>,
    pub count: u64,
}

impl<T> Default for EvmPool<T> {
    fn default() -> Self {
        Self { by_sender: BTreeMap::new(), count: 0 }
    }
}

impl<T: PooledNonce> EvmPool<T> {
    /// `0x42114e0`: for each recorded sender present in the pool, keep the transactions with a nonce
    /// strictly above the recorded one (in their order), remove the sender when none remain, and lower the
    /// count by the number removed, saturating at zero. Senders absent from the pool are skipped.
    pub fn prune(&mut self, nonces: &IncludedNonces) {
        for (sender, &limit) in nonces.as_map() {
            let Some(rows) = self.by_sender.get_mut(sender) else {
                continue;
            };
            let before = rows.len();
            rows.retain(|tx| tx.nonce() > limit);
            let removed = before.saturating_sub(rows.len()) as u64;
            if rows.is_empty() {
                self.by_sender.remove(sender);
            }
            self.count = self.count.saturating_sub(removed);
        }
    }

    /// Take the whole pool for a block, leaving an empty one (count zero) in its place.
    pub fn take(&mut self) -> Self {
        std::mem::take(self)
    }
}

/// The two lanes' pools.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmPools<T> {
    pub small: EvmPool<T>,
    pub big: EvmPool<T>,
}

impl<T> Default for EvmPools<T> {
    fn default() -> Self {
        Self { small: EvmPool::default(), big: EvmPool::default() }
    }
}

impl<T: PooledNonce> EvmPools<T> {
    pub fn pool_mut(&mut self, kind: EvmBlockKind) -> &mut EvmPool<T> {
        match kind {
            EvmBlockKind::Small => &mut self.small,
            EvmBlockKind::Big => &mut self.big,
        }
    }

    /// The take at the start of a `kind` block.
    pub fn take_for_block(&mut self, kind: EvmBlockKind) -> EvmPool<T> {
        self.pool_mut(pool_roles(kind).taken).take()
    }

    /// The prune after a `kind` block with the nonces it recorded.
    pub fn prune_after_block(&mut self, kind: EvmBlockKind, nonces: &IncludedNonces) {
        self.pool_mut(pool_roles(kind).pruned).prune(nonces);
    }
}
