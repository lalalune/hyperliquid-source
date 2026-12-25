//! Rebuild a pool that is too large from its best 5,000 transactions.
use crate::ext::{self, Evm, Pending, Queues, Time};
use alloy_consensus::transaction::Transaction;
use alloy_consensus::{EthereumTxEnvelope, TxEip4844};
use alloy_primitives::Address;
use std::cmp::Reverse;
use std::sync::LazyLock;
use std::time::Instant;

pub type Tx = EthereumTxEnvelope<TxEip4844>;

#[derive(Default)]
#[repr(C)]
pub struct Pool {
    queues: Queues,
    count: usize,
}

struct Row {
    tx: Tx,
    time: Time,
    /// Distance from the account nonce to the transaction nonce; 100 for a nonce that is already used.
    gap: u64,
    user: Address,
}

const KEEP: usize = 5000;
const STALE: u64 = 100;

/// `_label` is "small" or "big" at the caller. The node does not read it here.
pub fn trim(pool: &mut Pool, evm: &Evm, base_fee: u64, _label: &str) {
    let start = Instant::now();
    let mut rows = Vec::with_capacity(pool.count);
    let old = std::mem::take(pool);
    for (user, queue) in old.queues {
        for Pending(time, tx) in queue {
            let nonce = evm.account(&user).map_or(0, |account| account.nonce);
            let gap = tx.nonce().checked_sub(nonce).unwrap_or(STALE);
            rows.push(Row { tx, time, gap, user });
        }
    }
    rows.sort_by_key(|row| (Reverse(row.gap), row.tx.effective_tip_per_gas(base_fee)));
    for _ in 0..KEEP {
        let Some(Row { time, tx, user, .. }) = rows.pop() else { break };
        ext::insert(pool, time, user, tx, false);
    }
    let _ = start.elapsed();
    LazyLock::force(&ext::STARTUP);
}
