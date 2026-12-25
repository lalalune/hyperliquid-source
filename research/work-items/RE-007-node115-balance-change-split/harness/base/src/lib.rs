// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Report of an overflowing amount (stand-in for 0x4524e40, which the node calls through its slot table).
use std::hint::black_box;
use std::panic::Location;
#[inline(never)]
pub fn overflow_event(kind: u32, at: &'static Location<'static>) { if black_box(false) { panic!() } black_box((kind, at)); }
