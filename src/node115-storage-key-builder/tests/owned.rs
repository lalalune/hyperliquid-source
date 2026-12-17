#[path = "../owned.rs"]
mod adapter;
use adapter::{SlotKey, encode_storage_key};
use node115_storage_key_builder::build_storage_key;

#[test]
fn compare_frozen_keys() {
    let mut count = 0;
    for line in include_str!("../../../research/work-items/RE-011-storage-read-115/key-vectors.tsv")
        .lines()
        .skip(1)
    {
        let fields: Vec<_> = line.split('\t').collect();
        let address =
            core::array::from_fn(|i| u8::from_str_radix(&fields[1][2 * i..2 * i + 2], 16).unwrap());
        let limbs: Vec<_> = fields[2]
            .split(',')
            .map(|v| u64::from_str_radix(v, 16).unwrap())
            .collect();
        let slot = SlotKey {
            address,
            limbs: limbs.try_into().unwrap(),
        };
        let prefix = b"Es".to_vec();
        let key = encode_storage_key(&prefix, &slot);
        assert_eq!(key, build_storage_key(&prefix, &address, slot.limbs));
        for (byte, hex) in key.iter().zip(fields[4].as_bytes().chunks_exact(2)) {
            assert_eq!(
                *byte,
                u8::from_str_radix(core::str::from_utf8(hex).unwrap(), 16).unwrap()
            );
        }
        assert_eq!(key.len() * 2, fields[4].len());
        count += 1;
    }
    assert_eq!(count, 258);
}

#[test]
fn owned_parts_use_length_even_with_spare_capacity() {
    assert_eq!(core::mem::offset_of!(SlotKey, address), 32);
    let slot = SlotKey {
        address: core::array::from_fn(|i| i as u8),
        limbs: [1, 0, u64::MAX, 1 << 63],
    };
    for n in [0, 1, 51, 52, 53, 256] {
        let mut prefix = Vec::with_capacity(n + 7);
        prefix.resize(n, 0xab);
        let got = encode_storage_key(&prefix, &slot);
        prefix.fill(0);
        assert_eq!(got.len(), n + 52);
        assert!(got[..n].iter().all(|&x| x == 0xab));
        assert_eq!(&got[n..n + 20], &slot.address);
        assert_eq!(got[n + 20], 0x80);
        assert_eq!(got[n + 51], 1);
    }
}
