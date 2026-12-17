//! Fixed-size hexadecimal scalars.
//!
//! The target formats these into a stack buffer through one shared, non-generic writer
//! taking `(buffer, bytes, skip_leading_zero)` and then writes the text as a string.
//! `primitive-types` has the same shape but is not in the offline registry, so this is an
//! independent implementation of that interface.
use serde::{Serialize, Serializer};

/// Writes `0x` and the digits of `bytes` into `out`, returning the text written.
/// With `skip_leading_zero`, a zero high nibble of the first byte is dropped.
pub fn to_hex_raw<'a>(out: &'a mut [u8], bytes: &[u8], skip_leading_zero: bool) -> &'a str {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    out[0] = b'0';
    out[1] = b'x';
    let mut end = 2;
    for (index, byte) in bytes.iter().enumerate() {
        if index != 0 || !skip_leading_zero || byte >> 4 != 0 {
            out[end] = DIGITS[usize::from(byte >> 4)];
            end += 1;
        }
        out[end] = DIGITS[usize::from(byte & 15)];
        end += 1;
    }
    std::str::from_utf8(&out[..end]).expect("hexadecimal digits are ASCII")
}

macro_rules! fixed {
    ($($name:ident $size:literal),*) => {$(
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name(pub [u8; $size]);

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut text = [0; 2 + 2 * $size];
                serializer.serialize_str(to_hex_raw(&mut text, &self.0, false))
            }
        }
    )*};
}
fixed!(Cloid 16, Address 20, Hash 32);

/// 256-bit integer as little-endian 64-bit limbs, written as minimal hexadecimal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

impl Serialize for U256 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut bytes = [0; 32];
        for (chunk, limb) in bytes.chunks_exact_mut(8).zip(self.0.iter().rev()) {
            chunk.copy_from_slice(&limb.to_be_bytes());
        }
        let zeros = bytes.iter().take_while(|byte| **byte == 0).count();
        if zeros == bytes.len() {
            return serializer.serialize_str("0x0");
        }
        let mut text = [0; 66];
        serializer.serialize_str(to_hex_raw(&mut text, &bytes[zeros..], true))
    }
}

/// Byte string written as hexadecimal. The target stores a four-word shared buffer with the
/// pointer and length in words 1 and 2; `shared` only stands in for its fourth word.
pub struct EvmBytes {
    pub bytes: Vec<u8>,
    pub shared: usize,
}

impl Serialize for EvmBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        bytes(&self.bytes, serializer)
    }
}

fn bytes<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    if bytes.is_empty() {
        return serializer.serialize_str("0x");
    }
    let mut text = vec![0; 2 + 2 * bytes.len()];
    serializer.serialize_str(to_hex_raw(&mut text, bytes, false))
}
