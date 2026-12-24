//! Driver: calls the entry through a function pointer so it stays an exported, non-internal symbol
//! (in #115 its three callers reach it through the GOT slot 0x64e7878).
mod alloc_shim;
use i3925ca::*;
use std::hint::black_box;

fn main() {
    let r = CreateVault {
        name: std::env::args().next().unwrap_or_default(),
        description: Text(String::new()),
        initial_usd: 1,
        nonce: 2,
        max_usdc_fee: black_box(None),
    };
    let f = black_box(vault_address as fn(H160, &CreateVault) -> Result<H160, L1Err>);
    black_box(f(black_box(H160([1; 20])), &r).is_ok());
}
