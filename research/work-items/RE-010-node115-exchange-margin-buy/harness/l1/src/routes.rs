// SPDX-License-Identifier: MIT
//! The caller of the decision, in another unit.
use crate::margin_buy::*;
use std::hint::black_box;

/// Stands for the routing functions 0x22e7620 and 0x22e7ad0.
#[inline(never)]
pub fn keep(order: &Order, user: &User, ex: &Exchange) -> bool {
    match plan(order, user, ex) {
        Ok(p) => black_box(&p) as *const Plan as usize == 1,
        Err(c) => black_box(c) as u8 == 1,
    }
}
