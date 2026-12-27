//! Independently written driver for alloy-sol-types 1.6.1 `Error::type_check_fail_token::<Address>`.
//! Its callee `Error::type_check_fail::<&str>` is the compared function.
#![forbid(unsafe_code)]
use alloy_sol_types::{abi::token::WordToken, sol_data::Address, Error};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let token = black_box(WordToken(alloy_primitives::B256::ZERO));
    black_box(Error::type_check_fail_token::<Address> as fn(&WordToken) -> Error)(&token);
}
