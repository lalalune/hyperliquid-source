use node115_u64_key_hash::fresh_hash;

fn ref_siphash_1_3_u64(k0: u64, k1: u64, word: u64) -> u64 {
    fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
        *v0 = v0.wrapping_add(*v1);
        *v1 = v1.rotate_left(13) ^ *v0;
        *v0 = v0.rotate_left(32);
        *v2 = v2.wrapping_add(*v3);
        *v3 = v3.rotate_left(16) ^ *v2;
        *v0 = v0.wrapping_add(*v3);
        *v3 = v3.rotate_left(21) ^ *v0;
        *v2 = v2.wrapping_add(*v1);
        *v1 = v1.rotate_left(17) ^ *v2;
        *v2 = v2.rotate_left(32);
    }
    let mut v0 = k0 ^ 0x736f_6d65_7073_6575;
    let mut v1 = k1 ^ 0x646f_7261_6e64_6f6d;
    let mut v2 = k0 ^ 0x6c79_6765_6e65_7261;
    let mut v3 = k1 ^ 0x7465_6462_7974_6573;

    v3 ^= word;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= word;

    let b = 8u64 << 56;
    v3 ^= b;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;

    v2 ^= 0xff;
    for _ in 0..3 {
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^ v1 ^ v2 ^ v3
}

#[test]
fn matches_independent_siphash_1_3_reference_and_boundaries() {
    let cases = [
        (0, 0, 0),
        (u64::MAX, u64::MAX, u64::MAX),
        (0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908, 0x0706_0504_0302_0100),
        (1, 0, 1 << 63),
        (0, 1, 1 << 63),
        (0xdead_beef_cafe_babe, 0x0123_4567_89ab_cdef, 0x8000_0000_0000_0001),
    ];
    for (k0, k1, word) in cases {
        assert_eq!(fresh_hash(k0, k1, word), ref_siphash_1_3_u64(k0, k1, word));
    }
}

#[test]
fn single_bit_avalanche_across_keys_and_word() {
    let k0 = 0x1150_2233_4455_6677;
    let k1 = 0x8899_aabb_ccdd_eeff;
    let word = 0x0102_0304_0506_0708;
    let base = fresh_hash(k0, k1, word);

    let mut total_flips = 0u32;
    for bit in 0..64 {
        let mask = 1u64 << bit;
        for out in [
            fresh_hash(k0 ^ mask, k1, word),
            fresh_hash(k0, k1 ^ mask, word),
            fresh_hash(k0, k1, word ^ mask),
        ] {
            assert_ne!(out, base);
            total_flips += (out ^ base).count_ones();
        }
    }
    let avg = total_flips as f64 / 192.0;
    assert!(avg > 24.0 && avg < 40.0, "unexpected avalanche mean {avg}");
}

#[test]
fn key_order_asymmetry_and_determinism() {
    let h1 = fresh_hash(0x1111_2222_3333_4444, 0x5555_6666_7777_8888, 42);
    let h2 = fresh_hash(0x5555_6666_7777_8888, 0x1111_2222_3333_4444, 42);
    assert_ne!(h1, h2);
    assert_eq!(h1, fresh_hash(0x1111_2222_3333_4444, 0x5555_6666_7777_8888, 42));
}
