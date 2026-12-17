#![no_std]
use block_buffer::BlockBuffer;
use generic_array::{typenum::U128, GenericArray};

type Block = GenericArray<u8, U128>;
#[repr(C)]
pub struct State {
    words: [u64; 8],
    bits: u128,
    buffer: BlockBuffer<U128>,
}

extern "Rust" {
    fn opaque(words: *mut [u64; 8], blocks: *const Block, count: usize);
}

#[inline(never)]
unsafe fn process(words: *mut [u64; 8], blocks: *const [Block]) {
    opaque(words, blocks as *const Block, blocks.len());
}

#[no_mangle]
pub fn update(s: &mut State, bytes: &[u8]) {
    s.bits += (bytes.len() as u128) * 8;
    let words = &mut s.words;
    s.buffer
        .input_blocks(bytes, |blocks| unsafe { process(words, blocks) });
}

#[no_mangle]
pub fn finish(s: &mut State) {
    let words = &mut s.words;
    s.buffer.len128_padding_be(s.bits, |block| unsafe {
        process(words, core::slice::from_ref(block))
    });
}
