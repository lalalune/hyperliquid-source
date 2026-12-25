//! Independently written source: ERC-20 transfer call data, as node #115 builds it.
#![forbid(unsafe_code)]
use alloy_primitives::{Address, U256};
use alloy_sol_types::SolCall;
use std::hint::black_box as keep;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod erc20 {
    alloy_sol_types::sol! {
        function transfer(address to, uint256 amount) external returns (bool);
    }
}

#[inline(never)]
pub fn first(call: &erc20::transferCall) -> Vec<u8> {
    call.abi_encode()
}

#[inline(never)]
pub fn second(call: &erc20::transferCall) -> usize {
    call.abi_encode().len()
}

fn main() {
    let to: Address = keep(Address::ZERO);
    let amount: U256 = keep(U256::ZERO);
    let call = keep(erc20::transferCall { to, amount });
    keep(first(&call));
    keep(second(keep(&call)));
}
