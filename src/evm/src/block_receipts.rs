//! The per-transaction receipt row of the node #115 HyperEVM block builders `0x29a6b90`, `0x5601e50` and
//! `0x5605ee0` (`0x29a812c..0x29a84a9`, `0x56034b8..0x560384c`, `0x56074c4..0x5607857`): how revm's
//! execution result becomes the 0x28-byte receipt row, the block's running cumulative gas, and the
//! per-address gas total. Evidence and interpreted blocks: `research/work-items/RE-011-i3918-builder-receipt-row`.

use std::collections::BTreeMap;

use crate::block_log_scan::ExecutionStatus;

/// revm 41 `ResultGas`, as each result variant carries it (Success `+0x50`, Revert `+0x40`, Halt `+0x38`
/// of the 0x78-byte result).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResultGas {
    /// `+0x00`, total gas spent.
    pub spent: u64,
    /// `+0x08`, state gas; the builders never read it.
    pub state_spent: u64,
    /// `+0x10`, refund.
    pub refunded: u64,
    /// `+0x18`, EIP-7623 floor.
    pub floor: u64,
}

impl ResultGas {
    /// Gas used by the transaction: `max(spent - refunded, floor)` with the difference clamped at zero
    /// (`sub` / `cmovae` at `0x29a816a..0x29a8178`, `cmovbe` at `0x29a817f`).
    #[must_use]
    pub const fn used(&self) -> u64 {
        let net = self.spent.saturating_sub(self.refunded);
        if net < self.floor {
            self.floor
        } else {
            net
        }
    }
}

/// The 0x28-byte row pushed at `0x29a846c..0x29a84a1`: logs (`+0x00`), cumulative gas (`+0x18`), success
/// (`+0x20`), transaction type tag (`+0x21`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptRow<L> {
    pub logs: Vec<L>,
    pub cumulative_gas_used: u64,
    pub success: bool,
    pub tx_type: u8,
}

/// The receipt-side state a builder carries across one block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockReceipts<L> {
    pub rows: Vec<ReceiptRow<L>>,
    /// The running total (`[rsp+0x50]` in `0x29a6b90`), saturating at `u64::MAX`.
    pub cumulative_gas_used: u64,
    /// Gas per 20-byte address (the address the transaction iterator yields with each transaction), each
    /// total saturating at `u64::MAX` (`0x2db27d0` / `0x24221d0`, store at `0x29a8201`).
    pub gas_by_address: BTreeMap<[u8; 20], u64>,
}

impl<L> Default for BlockReceipts<L> {
    fn default() -> Self {
        Self::starting_at(0)
    }
}

impl<L> BlockReceipts<L> {
    /// Start with a given cumulative gas.
    #[must_use]
    pub fn starting_at(cumulative_gas_used: u64) -> Self {
        Self {
            rows: Vec::new(),
            cumulative_gas_used,
            gas_by_address: BTreeMap::new(),
        }
    }

    /// Record one executed transaction (revm returned `Ok`; an `Err` result, `[rsp+0x2e0] == 1` at
    /// `0x29a7bb8`, adds no row and no gas). Every variant contributes its `ResultGas::used`, and its logs go
    /// into the row whatever the status: a reverted or halted result keeps the logs revm returned with it.
    /// Returns the address's new total.
    pub fn push_result(
        &mut self,
        tx_type: u8,
        address: [u8; 20],
        status: ExecutionStatus,
        gas: ResultGas,
        logs: Vec<L>,
    ) -> u64 {
        let used = gas.used();
        self.cumulative_gas_used = self.cumulative_gas_used.saturating_add(used);
        let total = self.gas_by_address.entry(address).or_insert(0);
        *total = total.saturating_add(used);
        let total = *total;
        self.rows.push(ReceiptRow {
            logs,
            cumulative_gas_used: self.cumulative_gas_used,
            success: matches!(status, ExecutionStatus::Success),
            tx_type,
        });
        total
    }
}
