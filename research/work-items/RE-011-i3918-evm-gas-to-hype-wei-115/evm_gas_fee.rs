//! Clean-room safe Rust reconstruction of node #115 first-party `evm` (#3918)
//! CoreWriter / HyperEVM gas-to-HYPE-wei converter at `0x38c2000..0x38c20ab` (171 B):
//! - Default gas limit: `200_000` (`0x30d40`) when `gas_limit` is `None`.
//! - Scaling: `u128::from(gas) * u128::from(gas_price)` divided with ceiling by
//!   `10_000_000_000` (`10^10`, converting 18-decimal EVM wei to 8-decimal HyperCore wei).
//! - Upper bound: `0x0ccc_cccc_cccc_cccb` (`922_337_203_685_477_579`), returning
//!   `Err(BigErr::EvmGasOverflow)` (discriminant `0x162`) on overflow, or `Ok(wei as u64)`
//!   (discriminant `0x1a2`) otherwise.
//!
//! Independently authored with `#![forbid(unsafe_code)]` and zero external dependencies.
#![forbid(unsafe_code)]

pub const DEFAULT_EVM_ACTION_GAS: u64 = 200_000;
pub const EVM_TO_CORE_WEI_DIVISOR: u128 = 10_000_000_000;
pub const MAX_CORE_HYPE_WEI: u128 = 0x0ccc_cccc_cccc_cccb;

#[repr(u16)]
#[derive(Debug, Eq, PartialEq)]
pub enum BigErr {
    Owned([u64; 13]) = 0,
    EvmGasOverflow = 0x162,
    Sentinel = 0x1a1,
}

impl Drop for BigErr {
    #[inline(never)]
    fn drop(&mut self) {
        let _ = std::hint::black_box(self);
    }
}

/// Exact node #115 `0x38c2000..0x38c20ab` (171 B) gas fee -> HYPE wei conversion.
#[inline(never)]
pub fn gas_to_hype_wei(gas_price: u64, _ctx: u64, gas_limit: Option<u64>) -> Result<u64, BigErr> {
    let gas = gas_limit.unwrap_or(DEFAULT_EVM_ACTION_GAS);
    let prod = u128::from(gas)
        .checked_mul(u128::from(gas_price))
        .ok_or(BigErr::EvmGasOverflow)?;
    let wei = prod.div_ceil(EVM_TO_CORE_WEI_DIVISOR);
    if wei > MAX_CORE_HYPE_WEI {
        return Err(BigErr::EvmGasOverflow);
    }
    Ok(wei as u64)
}

#[used]
pub static KEEP_GAS_TO_HYPE_WEI: fn(u64, u64, Option<u64>) -> Result<u64, BigErr> = gas_to_hype_wei;

fn main() {
    let p = std::hint::black_box(1u64);
    let u = std::hint::black_box(0u64);
    let g = std::hint::black_box(Some(21_000u64));
    let _ = std::hint::black_box(KEEP_GAS_TO_HYPE_WEI(p, u, g));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn none_gas_limit_defaults_to_200_000_and_rounds_up() {
        // 200_000 * 100_000_000 (0.1 gwei) = 20_000_000_000_000 -> / 10^10 = 2_000 exact.
        assert_eq!(gas_to_hype_wei(100_000_000, 0, None), Ok(2_000));
        // 200_000 * 1 = 200_000 -> div_ceil(10^10) = 1.
        assert_eq!(gas_to_hype_wei(1, 0, None), Ok(1));
        // 0 gas price -> 0 wei.
        assert_eq!(gas_to_hype_wei(0, 0, None), Ok(0));
    }

    #[test]
    fn explicit_gas_limit_overrides_default_and_ceiling_rounds() {
        assert_eq!(gas_to_hype_wei(10_000_000_000, 0, Some(0)), Ok(0));
        assert_eq!(gas_to_hype_wei(10_000_000_000, 0, Some(1)), Ok(1));
        assert_eq!(gas_to_hype_wei(10_000_000_001, 0, Some(1)), Ok(2));
        assert_eq!(gas_to_hype_wei(9_999_999_999, 0, Some(1)), Ok(1));
    }

    #[test]
    fn max_core_hype_wei_boundary_accepts_cap_and_rejects_cap_plus_one() {
        // Construct exact boundary: wei = MAX_CORE_HYPE_WEI = 0x0ccc_cccc_cccc_cccb
        // Use gas_limit = 10_000_000_000 (10^10) so prod / 10^10 = gas_price exactly.
        let cap = MAX_CORE_HYPE_WEI as u64;
        assert_eq!(gas_to_hype_wei(cap, 0, Some(10_000_000_000)), Ok(cap));
        assert_eq!(
            gas_to_hype_wei(cap + 1, 0, Some(10_000_000_000)),
            Err(BigErr::EvmGasOverflow)
        );
        // u64::MAX * u64::MAX / 10^10 >> MAX_CORE_HYPE_WEI -> Err(EvmGasOverflow).
        assert_eq!(
            gas_to_hype_wei(u64::MAX, 0, Some(u64::MAX)),
            Err(BigErr::EvmGasOverflow)
        );
    }
}
