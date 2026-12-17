#[test]
fn address_continuation() {
    use core::hash::Hasher;
    let builder = DefaultHashBuilder::default();
    for n in 0..=16 {
        for i in 0..256u16 {
            let key = Address(core::array::from_fn(|j| (i as u8).wrapping_add(j as u8)));
            let mut actual = builder.build_hasher();
            let mut expected = builder.build_hasher();
            let prefix = [!i as u8; 16];
            for &byte in &prefix[..n] {
                actual.write_u8(byte);
            }
            rehash_address(&key, &mut actual);

            // Encode the blocks at the target MUL sites directly. Padding in a
            // consumed block is zero. The pending tail must keep its true width.
            if (1..=8).contains(&n) {
                let mut block = [0; 16];
                block[..n].copy_from_slice(&prefix[..n]);
                block[n..n + 8].copy_from_slice(&key.0[..8]);
                expected.write_u128(u128::from_le_bytes(block));
                for &byte in &key.0[8..] {
                    expected.write_u8(byte);
                }
            } else {
                if n > 8 {
                    let mut block = [0; 16];
                    block[..n].copy_from_slice(&prefix[..n]);
                    expected.write_u128(u128::from_le_bytes(block));
                }
                expected.write_u128(u128::from_le_bytes(key.0[..16].try_into().unwrap()));
                for &byte in &key.0[16..] {
                    expected.write_u8(byte);
                }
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
