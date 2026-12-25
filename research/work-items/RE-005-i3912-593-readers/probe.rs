// SPDX-License-Identifier: MIT
//! Compile roots for the two #115 sub-builder share checks.
#![allow(dead_code)]
mod ex;
mod model;
mod shares;
mod types;
use std::hint::black_box;
use types::{Address, Exchange};

type Wide = Exchange<[u8; 0xb70]>;

fn main() {
    black_box(shares::first_key as *const ());
    black_box(shares::simple as fn(_, &_, &_) -> _);
    black_box(shares::wide as fn(_, &_, &_) -> _);
    black_box(std::ptr::drop_in_place::<model::Error> as unsafe fn(*mut _));
    black_box(Exchange::<()>::user_known as fn(&Exchange<()>, &Address) -> bool);
    black_box(Wide::user_known as fn(&Wide, &Address) -> bool);
}

#[cfg(test)]
mod tests;
