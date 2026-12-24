//! MIT. Stand-in for the node's EIP-1559 calculator (slot 0x64df860). It is not compared.
#[derive(Clone, Copy)]
pub struct BaseFeeParams {
    pub max_change_denominator: u128,
    pub elasticity_multiplier: u128,
}

impl BaseFeeParams {
    pub const fn ethereum() -> Self {
        Self { max_change_denominator: 8, elasticity_multiplier: 2 }
    }
}

/// Base fee of the next block, from the rule in EIP-1559.
#[inline(never)]
pub fn calc_next_block_base_fee(gas_used: u64, gas_limit: u64, base_fee: u64, params: BaseFeeParams) -> u64 {
    let target = gas_limit / params.elasticity_multiplier as u64;
    let step = |gap: u64| {
        (base_fee as u128 * gap as u128 / (target as u128 * params.max_change_denominator)) as u64
    };
    if gas_used > target {
        base_fee + step(gas_used - target).max(1)
    } else {
        base_fee.saturating_sub(step(target - gas_used))
    }
}
