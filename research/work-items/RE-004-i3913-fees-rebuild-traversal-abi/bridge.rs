// SPDX-License-Identifier: MIT
// Independent layout recovery from #115 operands; helpers remain extern.
#![no_std]
use core::mem::MaybeUninit;
#[repr(C)]
pub struct Inputs { pub captures: [*const u8; 6], pub scales: [f64; 6] }
#[repr(C)]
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
#[unsafe(no_mangle)]
pub unsafe fn fee_bridge(out: *mut u8, inputs: &Inputs) -> *mut u8 {
    let mut scratch = MaybeUninit::uninit();
    let mut bound = usize::MAX;
    let mut traversal = Traversal {
        owned_scales: inputs.scales,
        length: 6, scales: core::ptr::null(), inputs,
        scratch: &mut scratch, bound: &mut bound,
        left: 0, right: usize::MAX, direction: 0,
    };
    let scales = inputs.scales;
    traversal.scales = scales.as_ptr();
    unsafe { drive(out, &mut traversal, scales.as_ptr(), 6) };
    out
}
unsafe extern "Rust" {
    fn tls_cell(initialize: bool) -> *const *const u8;
    static REGISTRY: unsafe fn() -> *const *const u8;
    fn traverse(out: *mut u8, count: usize, start: usize, splits: usize,
        minimum: usize, scales: *const f64, length: usize, consumer: *mut u8);
}
#[unsafe(no_mangle)]
pub unsafe fn fee_drive(out: *mut u8, traversal: &mut Traversal,
    scales: *const f64, length: usize) -> *mut u8 {
    let count = traversal.length;
    let worker = unsafe { *tls_cell(false) };
    let registry_cell = if worker.is_null() { unsafe { REGISTRY() } }
        else { unsafe { worker.add(0x110).cast::<*const u8>() } };
    let registry = unsafe { *registry_cell };
    let available = unsafe { *registry.add(0x208).cast::<usize>() };
    let consumer = unsafe { (traversal as *mut Traversal).cast::<u8>().add(8) };
    let splits = available.max(usize::from(count == usize::MAX));
    unsafe { traverse(out, count, 0, splits, 1, scales, length,
        consumer) };
    out
}
