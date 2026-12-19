//! Node #115 HyperEVM standard-precompile table entries for bn254 add, mul and pairing.
//!
//! The HyperEVM selector (0x46a0eb0, component evm) returns a revm-precompile 36
//! `PrecompileEthFn` for addresses 0x06, 0x07 and 0x08 that points at three
//! non-capturing closures. Coercing a closure to a fn pointer emits its
//! `FnOnce::call_once` shim, which is the whole function: it moves `gas_limit`
//! one argument register to the right, loads the Istanbul gas constants and
//! tail-calls the revm-precompile run function through the GOT.
//! MIT licensed.

use revm_precompile::bn254;
use revm_precompile::PrecompileEthFn;

/// Order follows the target table: 0x06 add, 0x07 mul, 0x08 pairing.
pub static BN254_ISTANBUL: [PrecompileEthFn; 3] = [
    |i, g| bn254::run_add(i, bn254::add::ISTANBUL_ADD_GAS_COST, g),
    |i, g| bn254::run_mul(i, bn254::mul::ISTANBUL_MUL_GAS_COST, g),
    |i, g| {
        bn254::run_pair(
            i,
            bn254::pair::ISTANBUL_PAIR_PER_POINT,
            bn254::pair::ISTANBUL_PAIR_BASE,
            g,
        )
    },
];
