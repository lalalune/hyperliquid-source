//! Layout witnesses for the observed insertion return stores.
#![no_std]
use core::mem::{size_of, MaybeUninit};

#[repr(C)]
pub struct Header {
    tag: Option<u64>,
    a: u64,
    b: u64,
}

#[repr(C)]
pub struct Byte {
    value: f64,
    flag: Option<bool>,
    rest: [u8; 23],
}

macro_rules! absent {
    ($name:ident, $payload:ty) => {
        const _: () = assert!(size_of::<$payload>() == 32);
        #[unsafe(no_mangle)]
        pub fn $name(dst: &mut MaybeUninit<(usize, Option<$payload>)>, index: usize) {
            dst.write((index, None));
        }
    };
}

absent!(header, Header);
absent!(byte, Byte);
absent!(words, [u64; 4]);
absent!(small_words, [u32; 8]);
