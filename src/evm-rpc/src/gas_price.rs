//! Node #115 quotes for the ordinary and big-block gas-price RPCs.

/// Both RPCs apply this floor in wei, including when there is no parent header.
pub const MIN_GAS_PRICE_WEI: u64 = 100_000_000;

/// The three parent header values consumed by the gas-price callbacks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParentGas {
    pub gas_used: u64,
    pub gas_limit: u64,
    pub base_fee_per_gas: u64,
}

/// Quote the next block on the selected lane. A parent belongs to either the
/// ordinary or the big-block lane. The two callbacks select it before this step.
/// Returns `None` at the native checked-add failure.
pub fn gas_price_quote(parent: Option<ParentGas>) -> Option<u64> {
    let Some(parent) = parent else {
        return Some(MIN_GAS_PRICE_WEI);
    };
    let target = parent.gas_limit / 2;
    let fee = parent.base_fee_per_gas;
    if target == 0 || parent.gas_used == target {
        return Some(fee.max(MIN_GAS_PRICE_WEI));
    }

    let distance = parent.gas_used.abs_diff(target);
    let change = u128::from(distance) * u128::from(fee) / (u128::from(target) * 8);
    let next = if parent.gas_used > target {
        // The native helper applies max(1) before narrowing to its low qword.
        fee.checked_add(change.max(1) as u64)?
    } else {
        fee.saturating_sub(change as u64)
    };
    Some(next.max(MIN_GAS_PRICE_WEI))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quote(used: u64, limit: u64, fee: u64) -> Option<u64> {
        gas_price_quote(Some(ParentGas {
            gas_used: used,
            gas_limit: limit,
            base_fee_per_gas: fee,
        }))
    }

    #[test]
    fn empty_equal_below_and_above_target() {
        assert_eq!(gas_price_quote(None), Some(MIN_GAS_PRICE_WEI));
        assert_eq!(quote(6, 12, 250_000_000), Some(250_000_000));
        assert_eq!(quote(12, 12, 250_000_000), Some(281_250_000));
        assert_eq!(quote(0, 12, 250_000_000), Some(218_750_000));
        assert_eq!(quote(0, 12, 100_000_001), Some(MIN_GAS_PRICE_WEI));
        assert_eq!(quote(9, 17, 200_000_000), Some(203_125_000));
    }

    #[test]
    fn zero_target_minimum_increase_wide_product_and_checked_add() {
        assert_eq!(quote(1, 1, 300_000_000), Some(300_000_000));
        assert_eq!(
            quote(80_000_001, 160_000_000, 200_000_000),
            Some(200_000_001)
        );
        assert_eq!(quote(0, u64::MAX, u64::MAX), Some(u64::MAX - u64::MAX / 8));
        assert_eq!(quote(2, 2, u64::MAX), None);
    }
}
