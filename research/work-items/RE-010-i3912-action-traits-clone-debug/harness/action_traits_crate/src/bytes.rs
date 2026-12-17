//! Fixed-size values and byte strings written as hexadecimal.
use crate::hex::{serialize_raw, serialize_text, serialize_uint};
use serde::{Serialize, Serializer};

macro_rules! fixed {
    ($($name:ident $size:literal),*) => {$(
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name(pub [u8; $size]);

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut text = [0; 2 + 2 * $size];
                serialize_raw(&mut text, &self.0, serializer)
            }
        }
    )*};
}
fixed!(Cloid 16, H160 20, Hash 32);

/// 256-bit integer as little-endian 64-bit limbs, written as minimal hexadecimal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

impl Serialize for U256 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut text = [0; 2 + 2 * 32];
        let mut bytes = [0; 32];
        for limb in 0..4 {
            bytes[8 * limb..8 * limb + 8].copy_from_slice(&self.0[3 - limb].to_be_bytes());
        }
        serialize_uint(&mut text, &bytes, serializer)
    }
}

/// Byte string with alloy's layout of four words, pointer and length in words 1 and 2; `shared`
/// only stands in for its fourth word. Like alloy's `Bytes`, it is hexadecimal text in a readable
/// format and raw bytes in MessagePack.
#[derive(Clone, Debug, PartialEq)]
pub struct EvmBytes {
    pub bytes: Vec<u8>,
    pub shared: usize,
}

impl Serialize for EvmBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serialize_text(&self.bytes, serializer)
        } else {
            serializer.serialize_bytes(&self.bytes)
        }
    }
}
