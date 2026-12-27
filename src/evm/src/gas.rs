//! Node #115 mode-13 intrinsic gas schedule and admission gate (`0x5be2560`, `0x5be0720`, `0x2b93030`).
//!
//! Grounded in `research/work-items/RE-021-precompile-preflight-115`:
//! - `tokens = zero_bytes + 4 * nonzero_bytes`
//! - `initial = 21000 + 4 * tokens + 2400 * access_addresses + 1900 * access_slots + 25000 * auth_items`
//!   plus `32000 + 2 * ceil(input_len / 32)` when `is_create` is true.
//! - `floor = 21000 + 10 * tokens` (EIP-7623).
//! - Admission checks `initial > gas_limit` (tag 3) before `floor > gas_limit` (tag 4).

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Mode13GasInput {
    pub zero_bytes: u64,
    pub nonzero_bytes: u64,
    pub access_addresses: u64,
    pub access_slots: u64,
    pub auth_items: u64,
    pub is_create: bool,
}

impl Mode13GasInput {
    pub fn from_calldata(data: &[u8], is_create: bool) -> Self {
        let zero_bytes = data.iter().filter(|&&b| b == 0).count() as u64;
        let nonzero_bytes = (data.len() as u64) - zero_bytes;
        Self {
            zero_bytes,
            nonzero_bytes,
            access_addresses: 0,
            access_slots: 0,
            auth_items: 0,
            is_create,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mode13GasBreakdown {
    pub tokens: u64,
    pub initial: u64,
    pub floor: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Mode13GasAdmission {
    /// Tag `3`: `initial > gas_limit`.
    InitialExceedsLimit = 3,
    /// Tag `4`: `floor > gas_limit` (when floor check enabled).
    FloorExceedsLimit = 4,
    /// Tag `0x21`: admitted (`initial <= gas_limit` and `floor <= gas_limit`).
    Admitted = 0x21,
}

/// Compute `(tokens, initial, floor)` under the node #115 mode-13 schedule (`0x5be2560`).
pub fn compute_mode13_gas(input: Mode13GasInput) -> Option<Mode13GasBreakdown> {
    let tokens = input.zero_bytes.checked_add(input.nonzero_bytes.checked_mul(4)?)?;
    let mut initial = 21_000u64
        .checked_add(tokens.checked_mul(4)?)?
        .checked_add(input.access_addresses.checked_mul(2_400)?)?
        .checked_add(input.access_slots.checked_mul(1_900)?)?
        .checked_add(input.auth_items.checked_mul(25_000)?)?;
    if input.is_create {
        let input_len = input.zero_bytes.checked_add(input.nonzero_bytes)?;
        let words = input_len.checked_add(31)? / 32;
        initial = initial.checked_add(32_000)?.checked_add(words.checked_mul(2)?)?;
    }
    let floor = 21_000u64.checked_add(tokens.checked_mul(10)?)?;
    Some(Mode13GasBreakdown {
        tokens,
        initial,
        floor,
    })
}

/// Evaluate node #115 mode-13 gas admission (`0x2b93030`).
pub fn admit_mode13_gas(
    breakdown: Mode13GasBreakdown,
    gas_limit: u64,
    disable_floor: bool,
) -> Mode13GasAdmission {
    if breakdown.initial > gas_limit {
        Mode13GasAdmission::InitialExceedsLimit
    } else if !disable_floor && breakdown.floor > gas_limit {
        Mode13GasAdmission::FloorExceedsLimit
    } else {
        Mode13GasAdmission::Admitted
    }
}

/// Parent fields read by the tag-1 price helper at 0x42131e0.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActionFeeParent {
    pub gas_used: u64,
    pub gas_limit: u64,
    pub base_fee_wei: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActionFeeError {
    /// Tag 0x161 at the pending-record guard.
    QueueFull,
    /// Local representation of the checked-add failure at 0x143e7fe.
    PriceOverflow,
    /// Tag 0x162 from conversion or the combined charge cap.
    FeeLimit,
}

impl ActionFeeParent {
    fn next_price(self) -> Result<u64, ActionFeeError> {
        // 0x143e6d0 with elasticity 2 and denominator 8. Apply the floor
        // only after the adjustment, including the zero-target path.
        let target = self.gas_limit / 2;
        let fee = self.base_fee_wei;
        let next = if target == 0 || self.gas_used == target {
            fee
        } else {
            let delta = u128::from(self.gas_used.abs_diff(target)) * u128::from(fee)
                / (8 * u128::from(target));
            if self.gas_used > target {
                // 0x143e7db selects max(delta, 1) before taking the low word.
                fee.checked_add(delta.max(1) as u64)
                    .ok_or(ActionFeeError::PriceOverflow)?
            } else {
                fee.saturating_sub(delta as u64)
            }
        };
        Ok(crate::clamp_base_fee_wei(next))
    }
}

/// Quote the tag-1 action charge in Core HYPE wei (0x2bff5dc..0x2bff66b,
/// 0x2bff726 and 0x2bffd86). A missing parent selects the fixed floor.
/// Supply the already resolved additional charge, or zero on the direct
/// path. This does not authorize a debit or append a pending record.
pub fn quote_action_fee(
    pending: usize,
    parent: Option<ActionFeeParent>,
    gas_limit: Option<u64>,
    additional_hype_wei: u64,
) -> Result<u64, ActionFeeError> {
    limit_action_fee(action_gas_charge(pending, parent, gas_limit)?, additional_hype_wei)
}

/// The gas part alone (0x2bff5dc..0x2bff66b). #115 looks up the prices for the
/// additional charge after this, and before the limit of the sum.
pub fn action_gas_charge(
    pending: usize,
    parent: Option<ActionFeeParent>,
    gas_limit: Option<u64>,
) -> Result<u64, ActionFeeError> {
    if pending >= 10 {
        return Err(ActionFeeError::QueueFull);
    }
    let price = match parent {
        Some(parent) => parent.next_price()?,
        None => crate::MIN_BASE_FEE_WEI,
    };

    // 0x38c2000 defaults only an absent limit and rounds up in 128 bits.
    let product = u128::from(gas_limit.unwrap_or(200_000)) * u128::from(price);
    let charge = product.div_ceil(10_000_000_000);
    if charge > 0x0ccc_cccc_cccc_cccb {
        return Err(ActionFeeError::FeeLimit);
    }
    Ok(charge as u64)
}

/// The sum of both charges (0x2bff726) and its limit (0x2bffd86).
pub fn limit_action_fee(gas_charge: u64, additional_hype_wei: u64) -> Result<u64, ActionFeeError> {
    let total = gas_charge.saturating_add(additional_hype_wei);
    if total > 10_000_000_000 {
        return Err(ActionFeeError::FeeLimit);
    }
    Ok(total)
}
