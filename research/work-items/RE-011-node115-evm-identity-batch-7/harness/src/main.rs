//! Independently written source for the two deposit log decoders of node #115.
#![forbid(unsafe_code)]

use alloy_primitives::{Address, Log, U256};
use alloy_sol_types::sol_data::{Address as A, Uint};
use alloy_sol_types::{Result, SolEvent, SolType};
use events::{Received, Transfer};
use std::hint::black_box as keep;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod events {
    alloy_sol_types::sol! {
        event Received(address indexed user, uint256 amount);
        event Transfer(address indexed from, address indexed to, uint256 value);
    }
}

/// Stand-in for the caller `0x42100c0`. Not compared.
#[inline(never)]
fn deposit(log: &Log) -> Option<(Address, U256)> {
    if let Ok(event) = Received::decode_log_validate(log) {
        return Some((event.user, event.amount));
    }
    let event = Transfer::decode_log_validate(log).ok()?;
    Some((event.from, event.value))
}

// The argument decoders next to both functions in the node, matched in batch 4.
// Here they only make rustc place the event decoders in another codegen unit
// than their caller.
#[inline(never)]
fn decode_u32(input: &[u8]) -> Result<(u32,)> {
    <(Uint<32>,)>::abi_decode_validate(input)
}
#[inline(never)]
fn decode_address_u64(input: &[u8]) -> Result<(Address, u64)> {
    <(A, Uint<64>)>::abi_decode_validate(input)
}
#[inline(never)]
fn decode_u64(input: &[u8]) -> Result<(u64,)> {
    <(Uint<64>,)>::abi_decode_validate(input)
}

fn main() {
    let input = keep(&[0u8; 64][..]);
    let _ = keep(decode_u32(input));
    let _ = keep(decode_address_u64(input));
    let _ = keep(decode_u64(input));
    let log = Log::default();
    keep(deposit(keep(&log)));
}
