// SPDX-License-Identifier: MIT
// Retain reserve and shrink for a range of alignments and sizes.
#[repr(align(32))]
pub struct Aligned(pub User);

#[unsafe(no_mangle)]
pub fn bytes(q: &mut Vec<u8>, n: usize) {
    q.reserve(n);
    q.shrink_to_fit()
}

#[unsafe(no_mangle)]
pub fn large(q: &mut Vec<[u8; 1025]>, n: usize) {
    q.reserve(n);
    q.shrink_to_fit()
}

#[unsafe(no_mangle)]
pub fn units(q: &mut Vec<()>, n: usize) {
    q.reserve(n);
    q.shrink_to_fit()
}

#[unsafe(no_mangle)]
pub fn aligned(q: &mut Vec<Aligned>, n: usize) {
    q.reserve(n);
    q.shrink_to_fit()
}
