//! Binary-grounded state guards for `simulate_panic.rs`, `raw_signature_tracker.rs`,
//! and `bole/user_state.rs` in node #115 `l1-shared`.
//!
//! Anchored to node #115 `.data.rel.ro` `Location`s and `.text` FDEs:
//! - `l1/src/simulate_panic.rs:10:13` (`0x6492ef0` -> 6 FDEs, `"explicit panic"` at `0x7db393`)
//! - `l1/src/raw_signature_tracker.rs:231:9` (`0x6468b38`, `0x64a7f08` -> 10 FDEs, cap `0x897` = 2,199)
//! - `l1/src/bole/user_state.rs:239:44` (`0x644d5d8`, `0x64aa2a8` -> 8 FDEs, status `2`/`3` code `0xc`)

/// Exact 14-byte panic message loaded at `0x2bdf889` (`l1/src/simulate_panic.rs:10:13`).
pub const EXPLICIT_PANIC_MESSAGE: &str = "explicit panic";

/// Maximum accepted raw-signature bucket index compared at `0x368b341` (`cmp rax, 0x897`).
pub const RAW_SIGNATURE_MAX_BUCKET_INDEX: u64 = 0x897;

/// BOLE user-state lookup status word for empty/zero reserve operation (`0x2bb9979`).
pub const BOLE_USER_STATUS_EMPTY: u64 = 2;

/// BOLE user-state lookup status word for rejected/missing reserve (`0x2bb99f8`).
pub const BOLE_USER_STATUS_ERROR: u64 = 3;

/// BOLE user-state error sub-code stored at `[rbx + 8]` on missing reserve (`0x2bb99f4`).
pub const BOLE_USER_ERR_MISSING_RESERVE: u8 = 0x0c;

/// Checks the `l1/src/simulate_panic.rs:10:13` (`0x2bdf881`) explicit-panic gate.
///
/// In node #115, `test cl, cl; jne normal_path` emits `"explicit panic"` when `allow_continue == false`.
pub const fn check_simulate_panic_gate(allow_continue: bool) -> Result<(), &'static str> {
    if allow_continue {
        Ok(())
    } else {
        Err(EXPLICIT_PANIC_MESSAGE)
    }
}

/// Validates a bucket index against `l1/src/raw_signature_tracker.rs:231:9` (`0x368b341`: `cmp rax, 0x897; ja`).
pub const fn raw_signature_bucket_in_bounds(bucket_index: u64) -> bool {
    bucket_index <= RAW_SIGNATURE_MAX_BUCKET_INDEX
}

/// Lookup outcome matching `l1/src/bole/user_state.rs:239:44` (`0x2bb98a0..0x2bb99ff`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoleUserLookupOutcome {
    /// Zero input amount short-circuits with `status = 2`, output amount `0` (`0x2bb9979`).
    ZeroAmount { status: u64 },
    /// Reserve missing or validation rejected (`status = 3`, sub-code `0x0c`, `0x2bb99f4`).
    MissingReserve { status: u64, err_code: u8 },
    /// Reserve resolved and available for user-state update.
    Resolved { reserve_index: usize },
}

/// Reconstructs the entry lookup guard of `l1/src/bole/user_state.rs:239:44` (`0x2bb98a0`).
pub const fn classify_bole_user_lookup(
    amount: u64,
    reserve_index: Option<usize>,
    reserve_valid: bool,
) -> BoleUserLookupOutcome {
    if amount == 0 {
        return BoleUserLookupOutcome::ZeroAmount {
            status: BOLE_USER_STATUS_EMPTY,
        };
    }
    match reserve_index {
        Some(idx) if reserve_valid => BoleUserLookupOutcome::Resolved { reserve_index: idx },
        _ => BoleUserLookupOutcome::MissingReserve {
            status: BOLE_USER_STATUS_ERROR,
            err_code: BOLE_USER_ERR_MISSING_RESERVE,
        },
    }
}

/// The four entries of the BOLE operation tables at 0x7d36f8 and 0x927af8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoleOperation {
    Borrow,
    Supply,
    Repay,
    Withdraw,
}

/// Exchange bytes 0x7ba through 0x7bd, in address order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoleAccess {
    pub block_borrow: bool,
    pub require_supply_liquidity: bool,
    pub enabled: bool,
    pub block_borrow_and_withdraw: bool,
}

impl BoleAccess {
    /// Entry to the simulation at 0x55defd0. A false result returns zero
    /// at 0x55e12e6 before attempting any reserve change.
    pub const fn can_simulate(self, operation: BoleOperation) -> bool {
        self.enabled
            && !(self.block_borrow_and_withdraw
                && matches!(operation, BoleOperation::Borrow | BoleOperation::Withdraw))
    }

    /// Full access check at 0x451d1c0. Success has tag 13 in the node.
    /// Only a gated supply reads the reserve word at +0x48.
    pub fn check(
        self,
        operation: BoleOperation,
        liquidity: impl FnOnce() -> Option<u64>,
    ) -> Result<(), u8> {
        if !self.can_simulate(operation) {
            return Err(10);
        }
        match operation {
            BoleOperation::Borrow if self.block_borrow => Err(5),
            BoleOperation::Supply if self.require_supply_liquidity => match liquidity() {
                None | Some(0) => Err(6),
                Some(_) => Ok(()),
            },
            _ => Ok(()),
        }
    }
}

/// Select the quantity for an uncapped BOLE operation (node #115, 0x2bb52a0).
///
/// An explicit request gets one attempt. Otherwise each refusal, including a
/// failed maximum lookup, advances to the next factor. A terminal fault
/// stops immediately. The first quantity stays an integer even above 2^53.
/// Only the two retries use binary64.
/// Return a successful no-op immediately, or the final refusal on exhaustion.
/// Both callbacks must leave the original position intact on refusal.
pub fn try_bole_amount<T, E>(
    requested: Option<u64>,
    mut maximum: impl FnMut() -> Result<u64, E>,
    mut attempt: impl FnMut(u64) -> Result<T, E>,
    is_refusal: impl Fn(&E) -> bool,
) -> Result<T, E> {
    if let Some(amount) = requested {
        return attempt(amount);
    }
    let mut result = maximum().and_then(&mut attempt);
    for factor in [0.99, 0.9] {
        if !matches!(&result, Err(error) if is_refusal(error)) {
            break;
        }
        result = maximum().and_then(|base| attempt((base as f64 * factor) as u64));
    }
    result
}

impl BoleOperation {
    /// Decision at 0x2bb94d8 / 0x55e106f after a successful reserve change.
    /// A present LTV of zero still requires the withdrawal check.
    pub const fn needs_updated_health(self, updated_ltv: Option<u64>) -> bool {
        match self {
            Self::Borrow => true,
            Self::Withdraw => updated_ltv.is_some(),
            Self::Supply | Self::Repay => false,
        }
    }
}

/// Policies selected by the two-leg BOLE settlement caller (0x2c622f0).
/// Values and ratios use the node's 10^14 scale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoleSimulationMode {
    Standard,
    Relaxed,
}

impl BoleSimulationMode {
    /// Utilization selector and minimum account level, in capture order.
    pub const fn selectors(self) -> (u8, u8) {
        match self {
            Self::Standard => (2, 3),
            Self::Relaxed => (0, 2),
        }
    }

    pub const fn utilization_limit(self) -> u64 {
        match self {
            Self::Standard => 90_000_000_000_000,
            Self::Relaxed => 95_000_000_000_000,
        }
    }

    /// Apply only when the utilization check is enabled and the ratio is available.
    pub const fn accepts_utilization(self, ratio: u64) -> bool {
        ratio <= self.utilization_limit()
    }

    /// Weight selected at 0x2bb8ead or 0x2bb8eef. The relaxed curve changes
    /// discontinuously at half scale. Both divisions truncate.
    pub fn collateral_weight(self, ltv: Option<u64>) -> Option<u64> {
        const ONE: u128 = 100_000_000_000_000;
        let ltv = u128::from(ltv?);
        let weight = match self {
            Self::Standard => ltv,
            Self::Relaxed if ltv < ONE / 2 => 2 * ltv * ONE / (ONE + ltv),
            Self::Relaxed => (ltv + ONE) / 2,
        };
        Some(weight as u64)
    }

    /// Input to the conversion call at 0x2bb8f4a, given the three weighted
    /// collateral sums in account result order (+0x18, +0x20, +0x28).
    pub fn conversion_input(self, debt: u64, weighted: [u64; 3]) -> u64 {
        let available = match self {
            Self::Standard => weighted[0],
            Self::Relaxed => weighted[1],
        };
        available.saturating_sub(debt).min(1_000_000_000_000_000) * 100
    }

    /// Compare a successful account valuation at 0x2bb90cf or 0x2bb9559.
    pub const fn accepts_health(self, debt: u64, weighted: [u64; 3]) -> bool {
        let level = if debt > weighted[2] {
            0
        } else if debt > weighted[1] {
            1
        } else if debt > weighted[0] {
            2
        } else {
            3
        };
        level >= self.selectors().1
    }
}
