// Compile-only representation of the observed Linux x86-64 output slots.
#![no_std]
use core::mem::{offset_of, size_of};

#[repr(C)]
pub struct Status {
    pub hardfork_version: u64,
    pub height: u64,
    pub evm_block_num: u64,
    pub block_time: [u32; 3],
    pub frozen: u8,
}

#[repr(C)]
pub struct Outcome {
    pub reply_words: [u64; 3],
    pub initial_height: u64,
    pub initial_flag: u8,
    pub status: Status,
}

const _: () = {
    assert!(size_of::<Outcome>() == 80 && size_of::<Status>() == 40);
    assert!(offset_of!(Outcome, initial_height) == 24);
    assert!(offset_of!(Outcome, initial_flag) == 32);
    assert!(offset_of!(Outcome, status) == 40);
    assert!(offset_of!(Status, hardfork_version) == 0);
    assert!(offset_of!(Status, height) == 8);
    assert!(offset_of!(Status, evm_block_num) == 16);
    assert!(offset_of!(Status, block_time) == 24);
    assert!(offset_of!(Status, frozen) == 36);
};
