// SPDX-License-Identifier: MIT
//! Reconstructed profiled sender lookup for #115. Only the fields read here are modeled.
#![forbid(unsafe_code)]
mod lock;
mod address;
use lock::{Id, Lock, Site};
use sampler::{Address, Meta, token};

#[repr(C)]
pub struct State {
    head: [u64; 138],
    meta: Box<Meta>,
    tail: [u64; 3],
}

#[inline(always)]
fn sender(meta: &Meta, contract: &Address) -> Address {
    for index in 0..meta.tokens.len() {
        if let Some(address) = token(&meta.tokens, index).contract {
            if address == *contract {
                return if meta.native == Some(index as u64) {
                    [0x22; 20]
                } else {
                    address::erc20_system_address(index as u64)
                };
            }
        }
    }
    [0; 20]
}

#[inline(never)]
pub fn lookup(id: &Id, state: &Lock<State>, contract: &Address, site: &Site) -> Address {
    lock::read(id, state, move |s| sender(&s.meta, contract), site)
}

fn main() {
    std::hint::black_box(lookup as *const ());
}
