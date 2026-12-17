#![forbid(unsafe_code)]
use bincode_fork::*;

pub fn enc_u8x20_vec(
    v: &[u8; 20],
    e: &mut EncoderImpl<VecWriter, Configuration>,
) -> Result<(), EncodeError> {
    encode_u8_array(v, e)
}

pub fn poly_vec_u64(v: &mut Vec<u64>, n: usize) {
    v.reserve(n);
}

pub fn poly_vec_u8(v: &mut Vec<u8>, s: &[u8]) {
    v.extend_from_slice(s);
}

pub fn poly_vec_32(v: &mut Vec<[u8; 32]>, n: usize) {
    v.reserve(n);
}
