//! The transaction-selection loop of the node #115 HyperEVM block builder `0x29a6b90`: which pooled
//! transactions it executes, which it drops, and the pool it writes back for the next block of its lane.
//!
//! Evidence and interpreted blocks: `research/work-items/RE-011-i3918-builder-leftovers`. The queue build and
//! the tip it orders by come from `RE-001-node115-evm-pool-queue`; the replace-insert from
//! `RE-001-node115-evm-pool-replace`.
//!
//! - The taken pool's per-sender vectors are sorted by descending nonce, so each vector's last row is the
//!   sender's lowest nonce, and every non-empty sender is pushed into a max-heap keyed by
//!   `(tip of that row, sender)` (`0x42124c0`). `None` (fee cap below the base fee) orders below every
//!   `Some`; equal tips pop the higher address first.
//! - Each pop (`0x24b8bb0`):
//!   - tip `None`: the sender's whole vector moves to a new pool, the leftovers (`[rsp+0xa0]`, insert
//!     `0x29a71cb`);
//!   - lowest nonce above the account nonce (an absent account reads as 0): the whole vector moves to the
//!     leftovers (`0x29a7a03`);
//!   - below it: that transaction is dropped and the sender is pushed again with its next row, if any;
//!   - equal: the row is popped. If the block's gas used plus its gas limit (saturating) exceeds the block
//!     gas limit, an empty block drops it and does not push the sender again (its later rows stay in the
//!     taken pool, which is discarded after the loop), while a non-empty block puts it back on the vector
//!     and moves the vector to the leftovers (`0x29a76a2`). Otherwise the sender is pushed again with its
//!     next row, if any, and the transaction goes to revm. `Err` drops it; `Ok` adds the receipt gas to the
//!     block's gas used, saturating.
//! - After the loop (heap empty) the taken pool is dropped and the leftovers are written into the lane's
//!   pool slot (`0x29a86de..0x29a89b7`), before the other lane's prune (`block_nonces`).

use std::collections::{BTreeMap, BinaryHeap};

use crate::block_nonces::{EvmPool, PooledNonce};
use crate::Address;

/// A pooled transaction as far as the selection loop reads it.
pub trait SelectableTx: PooledNonce {
    /// The gas limit (the qword after the nonce in every transaction type).
    fn gas_limit(&self) -> u64;
    /// The fee cap compared with the base fee: gas price for type 0 (`tx+0x40`), max fee per gas
    /// otherwise (`tx+0x50`).
    fn fee_cap(&self) -> u128;
    /// The priority-fee cap of types 2..4 (`tx+0x60`); `None` for types 0 and 1.
    fn priority_cap(&self) -> Option<u128>;
}

/// The heap key of a row (`0x4212661..0x42126a8`, `0x29a754d..0x29a7a3f`): `None` below the base fee,
/// otherwise `fee - base_fee`, capped by the priority cap where the type has one.
pub fn effective_tip<T: SelectableTx>(tx: &T, base_fee: u64) -> Option<u128> {
    let tip = tx.fee_cap().checked_sub(base_fee as u128)?;
    Some(match tx.priority_cap() {
        Some(cap) => tip.min(cap),
        None => tip,
    })
}

/// What revm made of an executed transaction, as the loop uses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Executed {
    /// Any `Ok` result (success, revert or halt) with its receipt gas (`max(spent - refunded, floor)`).
    Ok { gas: u64 },
    /// An `Err` result: the transaction is dropped.
    Err,
}

/// The loop's results, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selection<T> {
    /// Every transaction revm accepted, with its receipt gas, in execution order.
    pub included: Vec<(Address, T, u64)>,
    /// Stale-nonce rows, oversized rows of an empty block and `Err` results, in drop order.
    pub dropped: Vec<T>,
    /// The pool written back into the lane's slot for its next block.
    pub leftovers: EvmPool<T>,
    /// Rows left in the taken pool when the heap is empty; the builder drops them with that pool.
    pub discarded: BTreeMap<Address, Vec<T>>,
    /// The block's gas used (`[rsp+0x50]`).
    pub gas_used: u64,
}

/// `0x4210ce0`: insert `sender -> rows`, replacing any vector there; the count gains the new length and
/// loses the replaced one, saturating.
fn replace_insert<T>(pool: &mut EvmPool<T>, sender: Address, rows: Vec<T>) {
    let added = rows.len() as u64;
    let old = pool.by_sender.insert(sender, rows).map_or(0, |v| v.len() as u64);
    pool.count = pool.count.saturating_add(added).saturating_sub(old);
}

/// Run the selection loop of one block over the pool taken for it.
///
/// `account_nonce` reads the sender's current nonce from the block's state (0 for an absent account);
/// `execute` runs one transaction and must leave the state so that `account_nonce` sees its effect.
pub fn select_block<T, N, E>(
    taken: EvmPool<T>,
    base_fee: u64,
    block_gas_limit: u64,
    mut account_nonce: N,
    mut execute: E,
) -> Selection<T>
where
    T: SelectableTx,
    N: FnMut(&Address) -> u64,
    E: FnMut(&Address, &T) -> Executed,
{
    let mut queue = taken.by_sender;
    let mut heap = BinaryHeap::new();
    for (sender, rows) in queue.iter_mut() {
        // Descending nonce. Equal nonces (a replacement pair for the same sender) order by
        // ascending tip, so the row popped from the end is the highest-tip replacement and
        // the heap key is that tip, not whichever duplicate was inserted last.
        rows.sort_by(|a, b| {
            b.nonce()
                .cmp(&a.nonce())
                .then_with(|| effective_tip(a, base_fee).cmp(&effective_tip(b, base_fee)))
        });
        if let Some(last) = rows.last() {
            heap.push((effective_tip(last, base_fee), *sender));
        }
    }
    let mut out = Selection {
        included: Vec::new(),
        dropped: Vec::new(),
        leftovers: EvmPool::default(),
        discarded: BTreeMap::new(),
        gas_used: 0,
    };
    let repush = |heap: &mut BinaryHeap<(Option<u128>, Address)>, rows: &Vec<T>, sender: Address| {
        if let Some(next) = rows.last() {
            heap.push((effective_tip(next, base_fee), sender));
        }
    };
    while let Some((tip, sender)) = heap.pop() {
        let Some(lowest) = queue.get(&sender).and_then(|rows| rows.last()).map(|tx| tx.nonce()) else {
            continue;
        };
        let current = account_nonce(&sender);
        if lowest < current {
            // A stale head can never execute again (the account nonce only rises), so drop it
            // even when its fee is below the base fee; otherwise the `None`-tip leftover move
            // below would retain it and block the sender's executable successor every block.
            let rows = queue.get_mut(&sender).expect("sender present");
            let tx = rows.pop().expect("row present");
            out.dropped.push(tx);
            repush(&mut heap, rows, sender);
            continue;
        }
        if tip.is_none() {
            let rows = queue.remove(&sender).unwrap_or_default();
            replace_insert(&mut out.leftovers, sender, rows);
            continue;
        }
        if lowest > current {
            let rows = queue.remove(&sender).unwrap_or_default();
            replace_insert(&mut out.leftovers, sender, rows);
            continue;
        }
        let rows = queue.get_mut(&sender).expect("sender present");
        let tx = rows.pop().expect("row present");
        if out.gas_used.saturating_add(tx.gas_limit()) > block_gas_limit {
            if out.gas_used == 0 {
                out.dropped.push(tx);
            } else {
                let mut rows = queue.remove(&sender).expect("sender present");
                rows.push(tx);
                replace_insert(&mut out.leftovers, sender, rows);
            }
            continue;
        }
        repush(&mut heap, rows, sender);
        match execute(&sender, &tx) {
            Executed::Ok { gas } => {
                out.gas_used = out.gas_used.saturating_add(gas);
                out.included.push((sender, tx, gas));
            }
            Executed::Err => out.dropped.push(tx),
        }
    }
    out.discarded = queue.into_iter().filter(|(_, rows)| !rows.is_empty()).collect();
    out
}
