// MIT. Node #115 0x3d72360: the token list of an `(address,uint64)[]` reply.
#[cfg(not(feature = "run"))]
mod jem_shim;

use alloy_primitives::{hex, Address};
use alloy_sol_types::SolValue;

#[cfg(not(feature = "run"))]
#[global_allocator]
static GLOBAL: jem_shim::Jemalloc = jem_shim::Jemalloc;

mod abi {
    // Field names are inferred. The target fixes the types, their order on the
    // wire, and a struct (not tuple) layout: the integer sits before the address.
    alloy_sol_types::sol! {
        struct Row { address user; uint64 amount; }
    }
}
use abi::Row;

#[inline(never)]
fn reply(rows: &[Row]) -> Vec<u8> {
    rows.abi_encode()
}

fn main() {
    let mut rows = Vec::new();
    for (byte, amount) in [(0x11, 1), (0xfe, u64::MAX), (0, 0)] {
        rows.push(Row { user: Address::repeat_byte(byte), amount });
    }
    let reply = std::hint::black_box(reply as fn(&[Row]) -> Vec<u8>);
    for n in 0..=rows.len() {
        println!("{n} {}", hex::encode(reply(&rows[..n])));
    }
}
