#[test]
fn slot_continuation() {
    use core::hash::Hasher;
    let builder = DefaultHashBuilder::default();
    for n in 0..=16 {
        for bit in 0..256 {
            let mut key = Lanes([1, 2, 3, 4]);
            key.0[bit / 64] ^= 1 << (bit % 64);
            let [a, b, c, d] = key.0;
            let pack = |lo: u64, hi: u64| u128::from(lo) | (u128::from(hi) << 64);
            let mut actual = builder.build_hasher();
            let mut expected = builder.build_hasher();
            let mut block = [0; 16];
            for (j, byte) in block[..n].iter_mut().enumerate() {
                *byte = (j + 1) as u8;
                actual.write_u8(*byte);
            }
            hash_slot(&key, &mut actual);
            if (1..=8).contains(&n) {
                block[n..n + 8].copy_from_slice(&a.to_le_bytes());
                expected.write_u128(u128::from_le_bytes(block));
                expected.write_u128(pack(b, c));
                expected.write_u64(d);
            } else {
                if n > 8 {
                    expected.write_u128(u128::from_le_bytes(block));
                }
                expected.write_u128(pack(a, b));
                expected.write_u128(pack(c, d));
            }
            assert_eq!(actual.finish(), expected.finish());
            for byte in 1..=17 {
                actual.write_u8(byte);
                expected.write_u8(byte);
                assert_eq!(actual.finish(), expected.finish());
            }
        }
    }
}
