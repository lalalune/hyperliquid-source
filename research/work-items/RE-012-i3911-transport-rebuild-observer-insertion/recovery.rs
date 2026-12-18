// SPDX-License-Identifier: MIT
#![allow(clippy::missing_safety_doc)]
#[inline(always)]
fn key(bits: u64) -> u64 {
    if (bits as i64) < 0 { !bits } else { bits | (1 << 63) }
}
/// Extend an already sorted nonempty prefix, preserving equal-key order.
/// Caller provides `len` writable u64 words and 1 <= prefix <= len.
#[no_mangle]
pub unsafe fn recover(data: *mut u64, len: usize, prefix: usize) {
    if prefix.wrapping_sub(1) >= len { std::hint::unreachable_unchecked(); }
    for i in prefix..len {
        let value = *data.add(i);
        if key(value) < key(*data.add(i - 1)) {
            let mut j = i;
            loop {
                *data.add(j) = *data.add(j - 1);
                j -= 1;
                if j == 0 || key(value) >= key(*data.add(j - 1)) { break; }
            }
            *data.add(j) = value;
        }
    }
}
