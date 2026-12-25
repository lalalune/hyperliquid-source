// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod amounts;
pub mod error;
pub mod fee;
pub mod l1_map;
pub mod ledger;
pub mod quote;
pub mod spot_meta;

#[inline(never)]
pub fn keep() {
    fee::keep();
}
