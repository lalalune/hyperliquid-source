#![forbid(unsafe_code)]
//! Stand-in for the 256-bit integer of `primitive-types` 0.12.2 (big-endian conversion only).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);
impl U256 {
    pub fn from_big_endian(slice: &[u8]) -> Self {
        assert!(slice.len() <= 32);
        let mut whole = [0; 32];
        whole[32 - slice.len()..32].copy_from_slice(slice);
        let mut out = [0; 4];
        for i in 0..4 {
            out[3 - i] = u64::from_be_bytes(whole[8 * i..][..8].try_into().unwrap());
        }
        U256(out)
    }
}
impl From<&[u8]> for U256 {
    fn from(b: &[u8]) -> Self {
        Self::from_big_endian(b)
    }
}
