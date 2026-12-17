#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod consume;
pub mod vault_new;

#[inline(never)]
pub fn anchor_all() {
    vault_new::anchor();
    consume::anchor();
}
