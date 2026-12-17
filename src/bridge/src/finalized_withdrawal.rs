//! Node #115 VoteEthFinalizedWithdrawal action body `0x2c02dd0` (FDE
//! `0x2c02dd0..0x2c03083`, reached from dispatch arm 47 at `0x2bdbd73` and
//! from `0x2c08451`). It gates the amount, runs the Bridge2 state step
//! `0x44d7b10` through slot `0x64e7a68`, and after a decision builds the
//! ledger update `LedgerDelta::Withdraw` for the sink behind slot
//! `0x64e6ad0`.
//!
//! `0x54f2b10` is the same instruction sequence (only an unwind cleanup
//! callee differs). `0x54f2840` is a second instantiation with other
//! Exchange offsets. Its sink is `0x51fb310` (slot `0x64ebc18`), which
//! records the update. It builds the same delta. Evidence:
//! `research/work-items/RE-005-node115-bridge-request-mutation/finalized-withdrawal-ledger-event/`.

mod epoch;

use std::fmt;

use crate::state::{WithdrawalEntryError, BRIDGE2_OK_DISCRIMINANT};

/// `movabs rax, 0xccccccccccccccc; cmp r12, rax; jae` at
/// `0x2c02dea..0x2c02df7` on the amount at input +0x28. `0x44d7b10` repeats
/// the same bound, so from this caller its copy never fires.
pub const AMOUNT_LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;

/// Error word stored at `0x2c02f9e` with the amount at +8. Display arm
/// `0x46f08fd`: "Invalid input number".
pub const INVALID_INPUT_NUMBER: u16 = 0x154;

/// Error word of the `Err` value that the perp DEX 0 lookup builds eagerly
/// (`0x2c02e9e`, released by `0x44e0810`) and unwraps (`0x2c03022`).
/// Display arm `0x46f0d64`: "Invalid perp DEX".
pub const INVALID_PERP_DEX: u16 = 0x156;

/// Divisor of both conversions: f64 1e6 at `0x4599a0`.
pub const USD_SCALE: f64 = 1_000_000.0;

/// First qword of the delta (`0x2c02efb`). It is niche index 0, which is
/// the `{"type":"withdraw","usdc","nonce","fee"}` arm `0x53d3028` of
/// serializer `0x53d2ff0` and the no-release arm of `0x3fbb2a0`.
pub const WITHDRAW_DELTA_TAG: u64 = 0x8000_0000_0000_0000;

/// Bytes of the native delta moved into the sink (`mov edx, 0xb0` at
/// `0x2c02f6e`). Only the first 32 are written by `0x2c02dd0`.
pub const DELTA_IMAGE_LEN: usize = 0xb0;

/// Text of the unwrap at `0x2c03048`. The message at `0x7d3212` is followed
/// by the Debug form of the error. Debug `0x46ef6d0` formats the Display
/// form. The Location is `l1/src/dex_registry/clearinghouses.rs:11:29`.
pub const MISSING_PERP_DEX_PANIC: &str =
    "called `Result::unwrap()` on an `Err` value: Invalid perp DEX";

/// The error value 0x156. Its Debug form is its Display form, as in the
/// vtable `0x648c5f8` (drop `0x44e0810`, size 0x70, align 0x10, fmt
/// `0x46ef6d0`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InvalidPerpDex;

impl fmt::Display for InvalidPerpDex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Invalid perp DEX")
    }
}

impl fmt::Debug for InvalidPerpDex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// The `LedgerDelta` variant built here. The other 23 variants of the
/// 24-entry tables at `0x7bf998` and `0x9237b4` are outside this model.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LedgerDelta {
    /// `usdc` at +0x08, `nonce` at +0x10, `fee` at +0x18.
    Withdraw { usdc: f64, nonce: u64, fee: f64 },
}

impl LedgerDelta {
    /// The 32 bytes of the native 0xb0-byte image that `0x2c02dd0` writes
    /// (`0x2c02ee1..0x2c02f05`). The remaining bytes are never written there.
    pub fn image_prefix(&self) -> [u8; 32] {
        let Self::Withdraw { usdc, nonce, fee } = *self;
        let mut image = [0u8; 32];
        image[..8].copy_from_slice(&WITHDRAW_DELTA_TAG.to_le_bytes());
        image[8..16].copy_from_slice(&usdc.to_bits().to_le_bytes());
        image[16..24].copy_from_slice(&nonce.to_le_bytes());
        image[24..].copy_from_slice(&fee.to_bits().to_le_bytes());
        image
    }
}

/// Receiver of the slot call at `0x2c02f91`: RSI users (moved), RDX time,
/// RCX hash and R8 delta (moved).
pub trait LedgerSink {
    fn record(
        &mut self,
        users: Vec<[u8; 20]>,
        time: &[u8; 12],
        hash: &[u8; 32],
        delta: LedgerDelta,
    );
}

/// `0x3fbb2a0` (slot `0x64e6ad0`, 52 call sites). It releases the delta's
/// owned fields and the users vector. It never reads RDI (Exchange +0xb9b
/// at `0x2c02f91`), RDX or RCX, and none of its instructions stores through
/// a memory operand.
#[derive(Clone, Copy, Debug, Default)]
pub struct DiscardLedger;

impl LedgerSink for DiscardLedger {
    fn record(
        &mut self,
        _users: Vec<[u8; 20]>,
        _time: &[u8; 12],
        _hash: &[u8; 32],
        _delta: LedgerDelta,
    ) {
    }
}

/// Exchange fields that `0x2c02dd0` reads besides the state step's inputs.
#[derive(Clone, Copy, Debug)]
pub struct ExchangeView<'a> {
    /// `bridge2_withdraw_fee` (+0x4c0) of each 0x510-byte Clearinghouse in
    /// the vector at Exchange +0x7c8 (length +0x7d0), in perp DEX order.
    /// Only index 0 is read.
    pub perp_dex_withdraw_fees: &'a [u64],
    /// The 12 bytes at Exchange +0x60/+0x68. They are passed to the state
    /// step (R9) and read again for the sink.
    pub time: [u8; 12],
}

/// `0x2c02dd0`. `state_step` stands for `0x44d7b10` and returns its 112-byte
/// result image. The image is consumed as follows:
///
/// - Words other than 0x1a2 are forwarded with all 112 bytes
///   (`0x2c02fa9..0x2c02ff9`).
/// - 0x1a2 with byte 2 other than 1 is success without an event.
/// - 0x1a2 with byte 2 equal to 1 records the update. Its hash is image
///   bytes 3..35, not the input.
///
/// Success writes only the 0x1a2 word. A missing perp DEX 0 panics with
/// [`MISSING_PERP_DEX_PANIC`], but only on the decision path.
pub fn vote_eth_finalized_withdrawal(
    input: &[u8; 88],
    exchange: &ExchangeView<'_>,
    state_step: impl FnOnce(&[u8; 12]) -> [u8; 112],
    sink: &mut impl LedgerSink,
) -> Result<(), WithdrawalEntryError> {
    let amount = u64::from_le_bytes(input[40..48].try_into().unwrap());
    if amount >= AMOUNT_LIMIT {
        return Err(WithdrawalEntryError::AmountOutOfRange(amount));
    }
    let result = state_step(&exchange.time);
    record_decision(input, amount, exchange, result, sink)
}

fn record_decision(
    input: &[u8; 88],
    amount: u64,
    exchange: &ExchangeView<'_>,
    result: [u8; 112],
    sink: &mut impl LedgerSink,
) -> Result<(), WithdrawalEntryError> {
    if result[..2] != BRIDGE2_OK_DISCRIMINANT.to_le_bytes() {
        return Err(WithdrawalEntryError::Forwarded(result));
    }
    if result[2] != 1 {
        return Ok(());
    }
    let fee = exchange
        .perp_dex_withdraw_fees
        .first()
        .copied()
        .ok_or(InvalidPerpDex)
        .unwrap();
    // cvtsi2sd on an amount already below 2^63, then the unsigned u64
    // conversion of the fee (0x451210/0x450170); both divided by 1e6.
    let delta = LedgerDelta::Withdraw {
        usdc: amount as f64 / USD_SCALE,
        nonce: u64::from_le_bytes(input[32..40].try_into().unwrap()),
        fee: fee as f64 / USD_SCALE,
    };
    let users = vec![<[u8; 20]>::try_from(&input[48..68]).unwrap()];
    let hash: [u8; 32] = result[3..35].try_into().unwrap();
    sink.record(users, &exchange.time, &hash, delta);
    Ok(())
}

/// Logical owner fields at +0x80, +0xb8 and +0x1a0 for singleton requests.
/// Only insertions that reached AfterAggregateStore are in scope.
pub struct FreshWithdrawalState {
    pub pending: crate::WithdrawalMutationState,
    pub tracker: crate::raw_signature_tracker::RawSignatureTracker,
    pub finished: crate::state::FinishedWithdrawals,
}

impl FreshWithdrawalState {
    /// Follow the action through the vote, both removals, time store and sink.
    /// The two identical amount gates collapse into the one in the lookup.
    /// The lookup callback supplies the 0x36ca5b0 image. Missing requests
    /// expose only their known error word. A missing DEX on a decision
    /// panics after the owner mutations. The vote step is diagnostic.
    pub fn finalize(
        &mut self,
        input: &[u8; 88],
        exchange: &ExchangeView<'_>,
        lookup: impl FnOnce() -> [u8; 112],
        authority: &impl crate::raw_signature_tracker::VoteAuthority,
        sink: &mut impl LedgerSink,
    ) -> Result<crate::raw_signature_tracker::VoteStep, crate::state::WithdrawalLookupError> {
        let handoff = crate::state::lookup_fresh_withdrawal(&self.pending, input, lookup)?;
        let mut result = [0; 112];
        let step = handoff.vote_and_finish(
            &mut self.tracker,
            authority,
            |key| {
                self.pending.requests.remove(key);
            },
            |key| {
                let Ok(()) = self.finished.put(key, exchange.time, &mut [0; 12]);
            },
            &mut result,
        );
        let amount = u64::from_le_bytes(input[40..48].try_into().unwrap());
        record_decision(input, amount, exchange, result, sink)
            .map_err(crate::state::WithdrawalLookupError::Entry)?;
        Ok(step)
    }
}
