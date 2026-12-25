//! Node #115 EvmRawTx after sender recovery and the earlier checks.
//! The guard at 0x4210fa0 reads one ordered list. It neither inserts nor
//! removes a transaction. Success hands the pool flag to 0x434daa0.

use crate::{checks::TradingState, schedule_cancel::Moment};
use action_wire::Address;
use std::collections::BTreeMap;

/// Fields of an already decoded transaction with a cached identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub id: [u8; 32],
    pub nonce: u64,
    pub fee: u128,
    /// Absent for legacy and access-list transactions.
    pub priority_fee: Option<u128>,
}

pub type Pool = BTreeMap<Address, Vec<(Moment, Transaction)>>;

#[derive(Debug, Default)]
pub struct PendingPools {
    pub small: Pool,
    pub big: Pool,
}

/// Inner word at result +48, under outer tag 0x160 and inner tag 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Rejection {
    Duplicate = 38,
    Underpriced = 42,
}

fn sufficient(old: u128, new: u128) -> bool {
    old.checked_mul(110).is_some_and(|v| new >= v / 100)
}

impl TradingState {
    /// Check the pending list for the decoded sender. The address comes
    /// from the handler, independently of the outer action's admission key.
    /// The submit call receives the original flag byte, even though pool
    /// selection only distinguishes zero and nonzero.
    pub fn check_pending_evm(
        &self,
        pools: &PendingPools,
        sender: Address,
        now: Moment,
        incoming: &Transaction,
    ) -> Result<u8, Rejection> {
        let flag = self.evm_users.get(&sender).copied().unwrap_or(0);
        let pool = if flag == 0 { &pools.small } else { &pools.big };
        let Some(items) = pool.get(&sender) else {
            return Ok(flag);
        };
        for (then, old) in items {
            let (day, seconds, nanos) = then.fields();
            let expiry = Moment::new(day + 1, seconds, nanos).unwrap_or_else(Moment::maximum);
            if expiry <= now {
                continue;
            }
            if old.id == incoming.id {
                return Err(Rejection::Duplicate);
            }
            if old.nonce != incoming.nonce {
                continue;
            }
            if !sufficient(old.fee, incoming.fee) {
                return Err(Rejection::Underpriced);
            }
            let old_tip = old.priority_fee.unwrap_or_default();
            let new_tip = incoming.priority_fee.unwrap_or_default();
            if old_tip != 0 && new_tip != 0 && !sufficient(old_tip, new_tip) {
                return Err(Rejection::Underpriced);
            }
        }
        Ok(flag)
    }
}
