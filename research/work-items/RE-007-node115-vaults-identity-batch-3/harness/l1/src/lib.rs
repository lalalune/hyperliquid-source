#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod vault_amount;

#[inline(never)]
pub fn anchor_all() {
    vault_amount::anchor();
}
