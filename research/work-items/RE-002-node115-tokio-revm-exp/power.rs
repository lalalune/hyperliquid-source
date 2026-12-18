use revm_interpreter::primitives::U256;

#[no_mangle]
pub static POWER: fn(U256, U256) -> U256 = U256::pow;
