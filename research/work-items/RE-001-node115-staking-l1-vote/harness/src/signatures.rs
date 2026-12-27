// SPDX-License-Identifier: MIT
//! The signature tracker of one vote. The three functions are stand-ins with the observed signature; other packets rebuild
//! them (0x3f0e380, 0x3f0ed80, 0x3f0e460).
use crate::Address;
use crate::l1_map::L1Map;
use crate::staking::Weights;
use std::collections::BTreeSet;
use std::hint::black_box;

pub struct Signers {
    pub first: Option<Address>,
    pub second: Option<Address>,
}
#[allow(dead_code)]
#[repr(C)]
pub struct SignatureTracker {
    name: String,
    rounds: L1Map<(), [u64; 4]>,
    fractions: (f64, f64),
}
#[allow(improper_ctypes)]
unsafe extern "Rust" {
    safe fn opaque(x: *const u8) -> usize;
}
impl SignatureTracker {
    #[inline(never)]
    pub fn new(name: &str, first: f64, second: f64) -> Self {
        let rounds = black_box(L1Map::default());
        Self { name: name.to_string(), rounds, fractions: (first, second) }
    }
    #[inline(never)]
    pub fn has(&self, who: &Signers) -> bool {
        opaque((&raw const *self).cast()) == opaque((&raw const *who).cast())
    }
    #[inline(never)]
    pub fn add(&mut self, who: Signers, weights: &Weights, signers: &&BTreeSet<Address>) -> bool {
        opaque((&raw const *self).cast()) + opaque((&raw const who).cast())
            == opaque((&raw const *weights).cast()) + opaque((&raw const *signers).cast())
    }
}
