#![no_std]
#![allow(deprecated)]
extern crate generic_array;
use generic_array::{typenum::U64, GenericArray};

#[no_mangle]
pub fn encode(words: &mut [u64; 8]) {
    let mut bytes = GenericArray::<u8, U64>::default();
    for (chunk, word) in bytes.chunks_exact_mut(8).zip(words.iter()) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    #[cfg(require_from)]
    let array = <[u8; 64]>::from(bytes);
    #[cfg(all(owned, not(require_from)))]
    let array: [u8; 64] = bytes.into();
    #[cfg(not(owned))]
    let array = {
        let mut out = [0u8; 64];
        out.copy_from_slice(&bytes);
        out
    };
    // Both arrays have the same size and all bit patterns are valid.
    *words = unsafe { core::mem::transmute(array) };
}
