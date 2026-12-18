// Independently authored; MIT. No target bytes or addresses are build inputs.
#![no_std]
#[repr(C)]
pub struct Alphabet { decode: [u8; 128], encode: [u8; 58] }
const DIGITS: [u8; 58] = *b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const fn alphabet() -> Alphabet {
    let mut decode = [255; 128];
    let mut i = 0;
    while i < DIGITS.len() { decode[DIGITS[i] as usize] = i as u8; i += 1; }
    Alphabet { decode, encode: DIGITS }
}
#[no_mangle]
pub static RECIPIENT_ALPHABET: Alphabet = alphabet();
