#![no_std]
use core::mem::{align_of, size_of, MaybeUninit};

// Only two active cases. The opaque storage models the observed copy envelope.
#[repr(C, align(16))]
pub struct Slot {
    tag: u8,
    prefix: [MaybeUninit<u8>; 7],
    words: [MaybeUninit<u64>; 11],
}
const _: () = assert!(size_of::<Slot>() == 96 && align_of::<Slot>() == 16);

#[no_mangle]
pub fn account(dst: &mut MaybeUninit<Slot>, src: &[u8; 20]) {
    let base = dst.as_mut_ptr().cast::<u8>();
    // The byte ranges are disjoint from src and fit inside the slot.
    unsafe {
        base.write(0x11);
        base.add(1).copy_from_nonoverlapping(src.as_ptr(), 20);
    }
}

#[no_mangle]
pub fn message(dst: &mut MaybeUninit<Slot>, src: &[u64; 3]) {
    let base = dst.as_mut_ptr().cast::<u8>();
    unsafe {
        base.write(0x1e);
        let offset = if cfg!(packed_control) { 1 } else { 8 };
        base.add(offset).copy_from_nonoverlapping(src.as_ptr().cast(), 24);
    }
}
