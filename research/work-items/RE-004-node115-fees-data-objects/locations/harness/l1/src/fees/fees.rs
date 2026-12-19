// SPDX-License-Identifier: MIT
//! Node #115 FeeSchedule tier-vector monotonic check; panic Location l1/src/fees/fees.rs:259:57 (issue 3913).
#![forbid(unsafe_code)]
use std::hint::black_box;
use std::slice::Windows;

pub struct FeeSchedule {
    pub a: Vec<f64>,
    pub b: Vec<f64>,
}

impl FeeSchedule {
    #[inline(never)]
    pub fn check(&self) -> bool {
        !increases(&mut self.a.windows(2)) && !increases(&mut self.b.windows(2))
    }
}

// Line 259 and column 57 are the node Location (0x6468b98); the blank lines and the spaces keep the w[1] index there.
// Node 0x36e1b10 is Iterator::any over Windows<f64> with |w| w[1] > w[0], called out of line with size 2 from 0x36a283a.
// increases() is an inline(never) wrapper that reproduces that out-of-line body: a build device, not a claim about the
// node source. FeeSchedule here is a stand-in with two tier vectors.










































































































































































































































#[inline(never)]
pub fn increases(it: &mut Windows<'_, f64>) -> bool {
    it.any(|w|                                          w[1] > w[0])
}

fn main() {
    let s = FeeSchedule { a: black_box(vec![3.0, 2.0, 1.0]), b: black_box(vec![1.0]) };
    println!("{}", black_box(&s).check());
}
