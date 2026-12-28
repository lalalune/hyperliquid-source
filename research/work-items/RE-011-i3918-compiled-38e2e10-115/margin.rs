// SPDX-License-Identifier: MIT
use crate::Bytes;
use alloc::vec::Vec;

#[no_mangle]
pub fn margin(values: &(i64, u64, u64, i64), len: u32, limit: u64) -> Option<(Bytes, u64)> {
    let (a, b, c, d) = *values;
    let mut payload = Vec::<[u8; 32]>::with_capacity(4);
    // Model the encoder suffix stack for a four-word static head.
    let mut offsets = Vec::<usize>::with_capacity(4);
    offsets.push(4 * 32);
    let mut append = |prefix: u8, value: [u8; 8]| {
        let mut word = [prefix; 32];
        word[24..].copy_from_slice(&value);
        payload.push(word);
    };
    append((a >> 63) as u8, a.to_be_bytes());
    append(0, b.to_be_bytes());
    append(0, c.to_be_bytes());
    append((d >> 63) as u8, d.to_be_bytes());
    offsets.pop();
    drop(offsets);
    let bytes = Bytes::from(payload.into_flattened().into_boxed_slice());
    let gas = 5224 + 33 * u64::from(len);
    if gas <= limit {
        Some((bytes, gas))
    } else {
        None
    }
}
