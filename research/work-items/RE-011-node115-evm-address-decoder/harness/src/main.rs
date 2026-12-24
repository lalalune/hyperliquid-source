// MIT. Node #115 0x4e36d20: decode one ABI address argument and turn a panic into `None`.
mod ballast;
#[cfg(not(feature = "run"))]
mod jem_shim;

use alloy_sol_types::{sol_data, SolType};
use std::any::Any;
use std::panic::{catch_unwind, AssertUnwindSafe};

#[cfg(not(feature = "run"))]
#[global_allocator]
static GLOBAL: jem_shim::Jemalloc = jem_shim::Jemalloc;

#[derive(Clone, Copy)]
pub struct UserAddress([u8; 20]);

/// Stand-in: only the signature of `0x452a890` is modelled.
#[inline(never)]
fn panic_message(payload: Box<dyn Any + Send>) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        text.to_string()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "Box<dyn Any>".to_string()
    }
}

#[inline(never)]
fn decode_address(input: &[u8]) -> Option<UserAddress> {
    let decode = || {
        sol_data::Address::abi_decode_validate(input).map(|user| UserAddress(user.into_array()))
    };
    match catch_unwind(AssertUnwindSafe(decode)) {
        Ok(result) => result.ok(),
        Err(payload) => {
            panic_summary::argument_summary();
            panic_message(payload);
            None
        }
    }
}

fn main() {
    ballast::vectors();
    let decode = std::hint::black_box(decode_address as fn(&[u8]) -> Option<UserAddress>);
    for line in std::io::stdin().lines() {
        let input: Vec<u8> = line
            .unwrap()
            .as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        match decode(&input) {
            Some(user) => println!("{}", user.0.map(|byte| format!("{byte:02x}")).concat()),
            None => println!("none"),
        }
    }
}
