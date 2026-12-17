//! Independently authored MIT recovery of node115 ELF VA 0x4ef75a0.
use std::arch::x86_64::*;

/// Write two lowercase hex digits per input byte, without a prefix.
///
/// # Safety
/// Requires SSSE3 and a nonoverlapping writable output of 2*input.len() bytes.
/// The doubled length must fit in isize. Input is a valid, stable Rust slice.
#[no_mangle]
#[target_feature(enable = "ssse3")]
pub unsafe fn result_hex_ssse3(input: &[u8], output: *mut u8) {
    let digits = *b"0123456789abcdef";
    let table = _mm_loadu_si128(digits.as_ptr().cast());
    let mask = _mm_set1_epi8(15);
    let blocks = input.len() / 16 * 16;
    let mut offset = 0;
    while offset != blocks {
        let bytes = _mm_loadu_si128(input.as_ptr().add(offset).cast());
        let high_nibbles = _mm_srli_epi32(bytes, 4);
        let low = _mm_shuffle_epi8(table, _mm_and_si128(bytes, mask));
        let high = _mm_shuffle_epi8(table, _mm_and_si128(high_nibbles, mask));
        let first = _mm_unpacklo_epi8(high, low);
        let second = _mm_unpackhi_epi8(high, low);
        _mm_storeu_si128(output.add(2 * offset).cast(), first);
        _mm_storeu_si128(output.add(2 * offset + 16).cast(), second);
        offset += 16;
    }
    let tail = &input[blocks..];
    let output = output.add((input.len() * 2) & !31);
    for (j, byte) in tail.iter().enumerate() {
        let low = digits[(byte & 15) as usize];
        let high = digits[(byte >> 4) as usize];
        *output.add(2 * j) = high;
        *output.add(2 * j + 1) = low;
    }
}

/// Successful bit-9-set formatter path at 0x58603e0, including its `0x` prefix.
/// # Safety
/// Requires SSSE3. Allocation failure uses Rust's policy, not recovered ABI.
pub unsafe fn format_result_bytes_ssse3(input: &[u8]) -> String {
    let length = input
        .len()
        .checked_mul(2)
        .and_then(|n| n.checked_add(2))
        .filter(|n| *n <= isize::MAX as usize)
        .expect("hex output too large");
    let mut output = vec![0; length];
    output[..2].copy_from_slice(b"0x");
    result_hex_ssse3(input, output.as_mut_ptr().add(2));
    String::from_utf8(output).expect("hex alphabet is ASCII")
}
