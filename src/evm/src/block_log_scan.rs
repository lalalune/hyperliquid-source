//! The per-transaction log scan of the node #115 HyperEVM block builders `0x29a6b90`, `0x5601e50` and
//! `0x5605ee0` (`0x29a84a9..0x29a85f8`, `0x560384c..0x5603980`, `0x5607857..0x5607992`): which logs
//! reach the deposit filter `0x42100c0` and the CoreWriter parser `0x38bf120`, in which order, and with
//! which 32 context bytes. Evidence and interpreted blocks: `research/work-items/RE-011-i3918-builder-log-scan`.
//!
//! The builders hand both Vecs to `0x2c71250` (`sret+0x00` deposits, `sret+0x18` CoreWriter actions), which
//! runs every deposit before any CoreWriter action (`exchange::end_block`).

use crate::core_writer_action::core_writer_action_variant;
use crate::core_writer_gate::{core_writer_user_gate, CoreWriterUserState};
use crate::deposit_filter::DepositRecord;
use crate::journal::Log;
use crate::system::{
    core_writer_action_values_admitted, decode_core_writer_action9, parse_core_writer_frame,
    split_core_writer_payload, CORE_WRITER_ADDRESS, CORE_WRITER_RAW_ACTION_EVENT,
};

/// The fields of a pushed 0x128-byte CoreWriter element that the interpreted blocks read back (tag word,
/// user `+0xf0`, context `+0x104`), with the frame they came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreWriterElement {
    /// The `Action` tag word (`core_writer_action_variant`).
    pub tag: u64,
    /// Topic 1 of the `RawAction` log.
    pub user: [u8; 20],
    /// The 32 context bytes the builder passes (the transaction hash).
    pub context: [u8; 32],
    pub version: u8,
    pub action_id: u32,
    pub payload: Vec<u8>,
}

/// ABI `bytes` as the sole dynamic argument in canonical form (`offset == 0x20`). The interpreted blocks
/// only carry this form; how `0x392c7a0` treats other encodings is not characterised.
fn decode_abi_bytes(data: &[u8]) -> Option<&[u8]> {
    let word = |i: usize| -> Option<usize> {
        let w = data.get(32 * i..32 * i + 32)?;
        if w[..24].iter().any(|&b| b != 0) {
            return None;
        }
        usize::try_from(u64::from_be_bytes(w[24..].try_into().ok()?)).ok()
    };
    if word(0)? != 32 {
        return None;
    }
    let len = word(1)?;
    data.get(64..64usize.checked_add(len)?)
}

/// The CoreWriter step of the scan: the element `0x38bf120` pushes for `log`, or `None` when it pushes
/// nothing (not a `RawAction` log of `0x3333..33` with two topics, a refused frame, a payload or value
/// rule refusal, or a refused user). `users` is `None` when the caller has no `Exchange` maps; the user
/// checks are then skipped.
pub fn core_writer_element(
    log: &Log,
    context: &[u8; 32],
    is_disabled: impl Fn(u8, u32) -> bool,
    users: Option<&dyn CoreWriterUserState>,
) -> Option<CoreWriterElement> {
    if log.address != CORE_WRITER_ADDRESS
        || log.topics.len() != 2
        || log.topics[0] != crate::keccak256(CORE_WRITER_RAW_ACTION_EVENT.as_bytes())
    {
        return None;
    }
    let user: [u8; 20] = log.topics[1][12..].try_into().expect("20 bytes");
    let raw = decode_abi_bytes(&log.data)?;
    let frame = parse_core_writer_frame(raw, is_disabled).ok()?;
    if frame.action_id == 9 {
        decode_core_writer_action9(frame.payload).ok()?;
    } else {
        let words = split_core_writer_payload(frame.action_id, frame.payload)?.ok()?;
        if !core_writer_action_values_admitted(frame.action_id, &words) {
            return None;
        }
    }
    if let Some(users) = users {
        core_writer_user_gate(users, &user).ok()?;
    }
    let (tag, _, _) = core_writer_action_variant(frame.action_id)?;
    Some(CoreWriterElement {
        tag,
        user,
        context: *context,
        version: frame.version,
        action_id: frame.action_id,
        payload: frame.payload.to_vec(),
    })
}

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

impl From<&crate::interpreter::ExitKind> for ExecutionStatus {
    fn from(exit: &crate::interpreter::ExitKind) -> Self {
        match exit {
            crate::interpreter::ExitKind::Success => Self::Success,
            crate::interpreter::ExitKind::Revert => Self::Revert,
            crate::interpreter::ExitKind::Halt(_) => Self::Halt,
        }
    }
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
