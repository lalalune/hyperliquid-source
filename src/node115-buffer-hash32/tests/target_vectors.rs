//! Target-grounded boundary and adversarial tests for node #115
//! `0x61da8b0..0x61daa52` XXH32 buffer checksum (`RE-014-checksum-selector2-115`, `#3906`).

use node115_buffer_hash32::node115_buffer_hash32;

fn hash(bytes: &[u8], seed: u32) -> u32 {
    unsafe { node115_buffer_hash32(bytes.as_ptr(), bytes.len(), seed) }
}

#[test]
fn matches_known_xxh32_reference_vectors_and_null_pointer_contract() {
    // Standard XXH32 empty input vectors
    assert_eq!(hash(b"", 0), 0x02cc_5d05);
    assert_eq!(hash(b"", 0x9e37_79b1), 0x36b7_8ae7);

    // Null input ignores len and hashes empty with supplied seed
    assert_eq!(
        unsafe { node115_buffer_hash32(core::ptr::null(), 999, 0) },
        0x02cc_5d05
    );
    assert_eq!(
        unsafe { node115_buffer_hash32(core::ptr::null(), usize::MAX, 0x9e37_79b1) },
        0x36b7_8ae7
    );

    // Sub-16-byte word + byte tail path
    assert_eq!(hash(b"a", 0), 0x550d_7456);
    assert_eq!(hash(b"abc", 0), 0x32d1_53ff);
    assert_eq!(hash(b"abcd", 0), 0xa364_3705);
    assert_eq!(hash(b"abcdefghijklmno", 0), 0xb918_a375);
    assert_eq!(hash(b"0123456789abcdef", 0), 0xc2c4_5b69);
    assert_eq!(hash(b"0123456789abcdef0123456789abcdef", 0x9e37_79b1), 0xd5cb_f572);
}

#[test]
fn sixteen_byte_stripe_loop_unaligned_and_tail_boundaries() {
    // Exercise >=16-byte 4-lane stripe path plus 4-byte word and 1-byte tails
    let mut data = [0u8; 64];
    for (i, b) in data.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(31).wrapping_add(7);
    }
    let h16 = hash(&data[..16], 0);
    let h17 = hash(&data[..17], 0);
    let h20 = hash(&data[..20], 0);
    let h35 = hash(&data[..35], 0x1234_5678);
    assert_ne!(h16, h17);
    assert_ne!(h17, h20);
    assert_ne!(h35, hash(&data[..35], 0));

    // Unaligned pointer at offset +1 produces identical hash to aligned copy
    let aligned_copy: Vec<u8> = data[1..36].to_vec();
    let unaligned_hash =
        unsafe { node115_buffer_hash32(data.as_ptr().add(1), 35, 0xdead_beef) };
    assert_eq!(unaligned_hash, hash(&aligned_copy, 0xdead_beef));
}
