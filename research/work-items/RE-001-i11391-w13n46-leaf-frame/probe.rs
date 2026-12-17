// SPDX-License-Identifier: MIT
#![no_std]
#[repr(C)]
pub struct Words { pub words: [u64; 5] }
#[unsafe(no_mangle)]
pub fn empty_words() -> Words { Words { words: [0, 0, 8, 0, 0] } }
#[repr(C)]
pub struct Tagged { pub tag: u64, pub payload: [u8; 32] }
#[unsafe(no_mangle)]
pub fn tagged_payload(payload: [u8; 32]) -> Tagged {
    Tagged { tag: 0x8000000000000013, payload }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn layout_and_constructor() {
        assert_eq!(core::mem::size_of::<Words>(), 40);
        assert_eq!(core::mem::size_of::<Tagged>(), 40);
        assert_eq!(core::mem::offset_of!(Tagged, payload), 8);
        assert_eq!(empty_words().words, [0, 0, 8, 0, 0]);
    }
    #[test]
    fn payload_boundaries() {
        for fill in [0, 1, 127, 128, 255] {
            let input = [fill; 32];
            let output = tagged_payload(input);
            assert_eq!(output.tag, 0x8000000000000013);
            assert_eq!(output.payload, input);
        }
        for index in 0..32 {
            for value in [1, 128, 255] {
                let mut input = [0; 32]; input[index] = value;
                let output = tagged_payload(input);
                assert_eq!(output.payload, input);
                assert_eq!(output.tag, 0x8000000000000013);
            }
        }
    }
}
