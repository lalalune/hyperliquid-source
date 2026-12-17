// SPDX-License-Identifier: MIT
// Independently authored #115 bridge model; helper remains external.
// Safety: inputs points to a readable Inputs; out satisfies drive's contract.
// drive must return normally, respect Rust aliasing, and not retain stack pointers.
// Traversal alignment is a candidate local layout, not a recovered source type.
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
#[unsafe(no_mangle)]
pub unsafe fn fee_bridge(out: *mut u8, inputs: *const Inputs) -> *mut u8 {
    let mut scratch = MaybeUninit::uninit();
    let mut bound = usize::MAX;
    let mut storage = MaybeUninit::<Traversal>::uninit();
    let p = storage.as_mut_ptr();
    unsafe { core::ptr::copy_nonoverlapping(core::ptr::addr_of!((*inputs).scales).cast::<f64>(), core::ptr::addr_of_mut!((*p).owned_scales).cast::<f64>(), 6); }
    let mut scales = MaybeUninit::<[f64; 6]>::uninit();
    unsafe { core::ptr::copy_nonoverlapping(core::ptr::addr_of!((*inputs).scales).cast::<f64>(), scales.as_mut_ptr().cast::<f64>(), 6); }
    unsafe {
        core::ptr::addr_of_mut!((*p).length).write(6);
        core::ptr::addr_of_mut!((*p).scales).write(scales.as_ptr().cast::<f64>());
        core::ptr::addr_of_mut!((*p).inputs).write(inputs);
        core::ptr::addr_of_mut!((*p).scratch).write(&mut scratch);
        core::ptr::addr_of_mut!((*p).bound).write(&mut bound);
        core::ptr::addr_of_mut!((*p).left).write(0);
        core::ptr::addr_of_mut!((*p).right).write(usize::MAX);
        core::ptr::addr_of_mut!((*p).direction).write(0);
        drive(out, &mut *p, scales.as_ptr().cast::<f64>(), 6);
    }
    out
}
