// SPDX-License-Identifier: MIT
// Adapted from the independently authored MIT traversal-abi packet.
// #115 bridge transport only; the driver remains an opaque external call.
#![no_std]
use core::mem::MaybeUninit;
#[repr(C)]
pub struct Inputs { pub captures: [*const u8; 6], pub scales: [f64; 6] }
#[repr(C, align(16))]
pub struct Traversal {
    pub length: usize,
    pub scales: *const f64,
    pub inputs: *const Inputs,
    pub scratch: *mut MaybeUninit<u8>,
    pub bound: *mut usize,
    pub left: usize,
    pub right: usize,
    pub direction: u8,
    pub owned_scales: [f64; 6],
}
unsafe extern "Rust" {
    fn drive(out: *mut u8, traversal: &mut Traversal, scales: *const f64, length: usize);
}
/// Recovered normal-return bridge transport, not the driver implementation.
///
/// # Safety
/// Inputs/output must be valid and respect aliasing; drive must honor its ABI
/// and must not retain any of the stack-local pointers after returning.
#[unsafe(no_mangle)]
pub unsafe fn fee_bridge(out: *mut u8, inputs: &Inputs) -> *mut u8 {
    let mut scratch = MaybeUninit::uninit();
    let mut bound = usize::MAX;
    let owned_scales = inputs.scales;
    let scales = inputs.scales;
    let mut traversal = Traversal {
        owned_scales,
        length: 6, scales: scales.as_ptr(), inputs,
        scratch: &mut scratch, bound: &mut bound,
        left: 0, right: usize::MAX, direction: 0,
    };
    unsafe { drive(out, &mut traversal, scales.as_ptr(), 6) };
    out
}
