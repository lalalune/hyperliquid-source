//! The per-transaction log scan of the node #115 HyperEVM block builders `0x29a6b90`, `0x5601e50` and
//! `0x5605ee0` (`0x29a84a9..0x29a85f8`, `0x560384c..0x5603980`, `0x5607857..0x5607992`): which logs
//! reach the deposit filter `0x42100c0` and the CoreWriter parser `0x38bf120`, in which order, and with
//! which 32 context bytes. Evidence and interpreted blocks: `research/work-items/RE-011-i3918-builder-log-scan`.
//!
//! The builders hand both Vecs to `0x2c71250` (`sret+0x00` deposits, `sret+0x18` CoreWriter actions), which
//! runs every deposit before any CoreWriter action (`exchange::end_block`).

use crate::deposit_filter::DepositRecord;
use crate::journal::Log;

/// The class of revm's execution result, read from its first word (`cmp qword [rsp+0x40], 0` at
/// `0x29a84a9`, `[rsp+0x1e8]` at `0x560384c`, `[rsp+0x1e0]` at `0x5607857`). A non-negative word is the
/// success variant. Revert and halt are inferred names for the two niche words the interpreted blocks
/// use (`0x8000000000000000`, `0x8000000000000001`); the scan only reads the sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutionStatus {
    Success,
    Revert,
    Halt,
}

impl ExecutionStatus {
    /// The receipt's success byte (`setns` at `0x29a83f4`) and the scan gate (`js` at `0x29a84af`) read
    /// the same sign bit.
    #[must_use]
    pub const fn scans_logs(self) -> bool {
        matches!(self, Self::Success)
    }
}

/// The two Vecs a builder fills while it executes a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedLogs<A> {
    /// 0x48-byte records, in log order across the block (`Vec` grown through GOT `0x64e6e50`).
    pub deposits: Vec<DepositRecord>,
    /// 0x128-byte CoreWriter elements, pushed by `0x38bf120` itself (`0x3913e20`).
    pub actions: Vec<A>,
}

impl<A> Default for ScannedLogs<A> {
    fn default() -> Self {
        Self {
            deposits: Vec::new(),
            actions: Vec::new(),
        }
    }
}

impl<A> ScannedLogs<A> {
    /// Scan the logs of one executed transaction.
    ///
    /// `tx_hash` is the transaction hash (`0x22da790` in `0x29a6b90`, its copy `0x5adfc70` in the other two
    /// builders), passed as the context of both calls. Logs of a reverted or halted transaction are not
    /// scanned at all. Otherwise every log, in order, goes to `deposit` first; only when it returns `None`
    /// (`out+0 != 1`) does the same log go to `core_writer`. A refused CoreWriter log pushes nothing and the
    /// scan goes on with the next log.
    pub fn scan_transaction(
        &mut self,
        tx_hash: &[u8; 32],
        status: ExecutionStatus,
        logs: &[Log],
        mut deposit: impl FnMut(&Log, &[u8; 32]) -> Option<DepositRecord>,
        mut core_writer: impl FnMut(&Log, &[u8; 32]) -> Option<A>,
    ) {
        if !status.scans_logs() {
            return;
        }
        for log in logs {
            match deposit(log, tx_hash) {
                Some(record) => self.deposits.push(record),
                None => {
                    if let Some(action) = core_writer(log, tx_hash) {
                        self.actions.push(action);
                    }
                }
            }
        }
    }
}
