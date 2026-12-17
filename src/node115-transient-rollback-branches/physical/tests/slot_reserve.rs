//! Tag 10 reserves before equality at #115 0x5be2010, even for replacement.
use core::hash::BuildHasher;
use node115_transient_rollback_physical::*;

fn apply(map: &mut Transient, address: Address, key: Lanes, value: Lanes) {
    let mut record = [0xa5; 88];
    record[0] = 10;
    record[1..21].copy_from_slice(&address.0);
    for (dst, lane) in record[24..]
        .chunks_exact_mut(8)
        .zip(key.0.into_iter().chain(value.0))
    {
        dst.copy_from_slice(&lane.to_le_bytes());
    }
    assert!(rollback_transient_record(Some(map), &record));
}

#[test]
fn replace_at_zero_growth_left() {
    for (live, capacity) in [(13, 28), (14, 56), (28, 56)] {
        let mut map = Transient::default();
        let address = Address([0x42; 20]);
        let slots = address_entry(&mut map, address).or_default();
        // Force one cluster for any TLS seed, so deletion leaves tombstones.
        let key = |i| Lanes([1, 2, 3, i]);
        let bucket = |i| (slots.hasher().hash_one(key(i)) & 31) as usize;
        let mut counts = [0; 32];
        let last = (0..=32 * 27)
            .find(|&i| {
                counts[bucket(i)] += 1;
                counts[bucket(i)] == 28
            })
            .unwrap();
        let mut cluster = (0..=last).filter(|&i| bucket(i) == bucket(last));
        let keys: [Lanes; 28] = core::array::from_fn(|_| key(cluster.next().unwrap()));
        let value = |i: usize| Lanes([i as u64, 4, 5, 6]);
        for (i, &k) in keys.iter().enumerate() {
            apply(&mut map, address, k, value(i));
        }
        for &k in &keys[live..] {
            apply(&mut map, address, k, Lanes([0; 4]));
        }
        assert_eq!(existing_slots(&mut map, &address).unwrap().capacity(), live);
        let changed = Lanes([0, 0, 0, 1 << 63]);
        apply(&mut map, address, keys[0], changed);
        let slots = existing_slots(&mut map, &address).unwrap();
        assert_eq!((slots.len(), slots.capacity()), (live, capacity));
        for (i, k) in keys.iter().enumerate() {
            let expected = if i == 0 { changed } else { value(i) };
            assert_eq!(slots.get(k).copied(), (i < live).then_some(expected));
        }
    }
}
