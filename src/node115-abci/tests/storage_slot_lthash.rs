use node115_abci::lt_hash::{
    LtHash,
    storage_update::{StorageEffect, storage_element},
};
const EXPECTED: &str = include_str!(
    "../../../research/work-items/RE-011-node115-storage-slot-lthash-update/expected.tsv"
);
fn decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
#[test]
fn native_order_and_storage_changes_match_independent_xofs() {
    let address = std::array::from_fn(|i| i as u8);
    let source: [u8; 32] = std::array::from_fn(|i| i as u8);
    let limbs =
        std::array::from_fn(|i| u64::from_le_bytes(source[8 * i..8 * i + 8].try_into().unwrap()));
    let old = std::array::from_fn(|i| 31 - i as u8);
    let mut hash = LtHash::new();
    for (i, (value, line)) in [&old, &source]
        .into_iter()
        .zip(EXPECTED.lines())
        .enumerate()
    {
        let (pre, xof) = line.split_once(' ').unwrap();
        assert_eq!(
            storage_element(&address, limbs, value).as_slice(),
            decode(pre)
        );
        assert_eq!(
            hash.update_storage_slot(
                &address,
                limbs,
                if i == 0 { None } else { Some(&old) },
                value
            ),
            StorageEffect::StoreValue
        );
        assert_eq!(hash.hash.as_slice(), decode(xof));
        assert_eq!((hash.n_elements, hash.n_bytes), (1, 84));
    }
}
#[test]
fn unchanged_avoids_counter_and_lane_mutation_even_at_a_saturating_boundary() {
    let value = [0xa5; 32];
    let mut hash = LtHash::new();
    hash.hash.fill(42);
    let before = hash.clone();
    assert_eq!(
        hash.update_storage_slot(&[0; 20], [9; 4], Some(&value), &value),
        StorageEffect::Unchanged
    );
    assert_eq!(hash, before);
    let mut changed = value;
    changed[31] ^= 1;
    assert_eq!(
        hash.update_storage_slot(&[0; 20], [9; 4], Some(&value), &changed),
        StorageEffect::StoreValue
    );
    assert_ne!(hash, before);
}
