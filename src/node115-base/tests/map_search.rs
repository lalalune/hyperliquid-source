//! Search at 0x24c5280 and entry transitions at 0x2dbaf90 in Linux node #115.
use node115_base::l1_map::L1Map;
use std::collections::VecDeque;

fn wrapped(len: u64, second: usize) -> L1Map<u64, u64> {
    let mut rows = VecDeque::with_capacity(len as usize);
    // Move the logical start without sorting or copying the resulting ring.
    let head = rows.capacity() - len as usize + second;
    rows.extend((0..head).map(|_| (0, 0)));
    rows.extend((0..len - second as u64).map(|i| (2 * i, i)));
    rows.drain(..head);
    rows.extend((len - second as u64..len).map(|i| (2 * i, i)));
    assert_eq!(rows.as_slices().1.len(), second);
    L1Map::Small(rows)
}

#[test]
fn hit_and_insertion_point_across_every_split() {
    for size in [31, 32, 63, 64] {
        for second in 1..size as usize {
            for key in 0..=2 * size {
                let mut map = wrapped(size, second);
                let hit = key < 2 * size && key % 2 == 0;
                let old = hit.then_some(key / 2);
                assert_eq!(map.get(&key).copied(), old);
                assert_eq!(map.insert(key, 1000), old);
                assert_eq!(map.is_large(), !hit && size == 64);
                assert_eq!(map.get(&key), Some(&1000));
                assert_eq!(map.remove(&key), Some(1000));
                assert_eq!(map.len(), (size - u64::from(hit)) as usize);
                for i in 0..size {
                    assert_eq!(map.get(&(2 * i)).copied(), (key != 2 * i).then_some(i));
                }
            }
        }
    }
}

#[test]
fn direct_removal_demotes_before_the_next_entry_lookup() {
    let mut map = wrapped(64, 27);
    map.entry(1).or_insert(1000);
    assert!(map.is_large());
    for i in 0..33 {
        assert_eq!(map.remove(&(2 * i)), Some(i));
    }
    assert_eq!(map.len(), 32);
    assert_eq!(*map.entry(1).or_default(), 1000);
    assert!(map.is_large());
    assert_eq!(map.remove(&1), Some(1000));
    assert!(!map.is_large());
    assert_eq!(*map.entry(66).or_default(), 33);
    let L1Map::Small(rows) = map else {
        panic!("31 rows should have returned to the deque");
    };
    assert!(rows.into_iter().eq((33..64).map(|i| (2 * i, i))));
}

#[test]
fn tree_miss_also_rechecks_the_length_but_occupied_removal_does_not() {
    use node115_base::l1_map::Entry;
    use std::cmp::Reverse;
    for size in [0, 1, 31, 32, 33] {
        let pair = |n: u64| ((Reverse((n % 5) as u32), n), n + 1);
        let mut map = L1Map::Large((0..size).map(pair).collect());
        assert_eq!(map.remove(&pair(size).0), None);
        assert_eq!(map.is_large(), size >= 32);
        assert_eq!(map.len(), size as usize);
        for i in 0..size {
            assert_eq!(map.get(&pair(i).0), Some(&(i + 1)));
        }
        if size == 32 {
            let Entry::Occupied(entry) = map.entry(pair(0).0) else {
                panic!("lost first key")
            };
            assert_eq!(entry.remove_entry(), pair(0));
            assert!(map.is_large());
            assert_eq!(map.remove(&pair(0).0), None);
            assert!(!map.is_large());
        }
    }
}

#[test]
fn insertion_returns_previous_values_across_both_switches() {
    // The two insertion witnesses have different key/value widths (0x4dd0520, 0x4dd0ec0).
    let mut addresses = L1Map::new();
    let mut records = L1Map::new();
    for i in (0u8..64).rev() {
        assert_eq!(addresses.insert([i; 20], u64::from(i)), None);
        assert_eq!(records.insert(u64::from(i), [i; 21]), None);
    }
    for i in [0u8, 32, 63, 64, 31, 64] {
        let k = u64::from(i);
        let old = addresses.get(&[i; 20]).copied();
        assert_eq!(records.get(&k).copied(), old.map(|v| [v as u8; 21]));
        assert_eq!(addresses.insert([i; 20], 255 - k), old);
        assert_eq!(records.insert(k, [!i; 21]), old.map(|v| [v as u8; 21]));
        assert_eq!(addresses.is_large(), addresses.len() == 65);
        assert_eq!(records.is_large(), records.len() == 65);
        *addresses.get_mut(&[i; 20]).unwrap() = k;
        *records.get_mut(&k).unwrap() = [i; 21];
    }
    for i in 0u8..34 {
        assert_eq!(records.remove(&u64::from(i)), Some([i; 21]));
        assert_eq!(addresses.remove(&[i; 20]), Some(u64::from(i)));
    }
    assert!(!addresses.is_large() && !records.is_large());
    for i in 34u8..65 {
        assert_eq!(addresses.get(&[i; 20]), Some(&u64::from(i)));
        assert_eq!(records.get(&u64::from(i)), Some(&[i; 21]));
    }
}

#[test]
fn insert_moves_float_bits_without_normalizing_the_value() {
    // 0x2dbeb50, 0x2dc13a0, 0x4dcf640 take the value in xmm0.
    let mut map = L1Map::<u64, f64>::new();
    let nan = f64::from_bits(0xfff8_1122_3344_5566);
    for key in 0..64 {
        assert!(map.insert(key, nan).is_none());
    }
    assert_eq!(map.insert(0, -0.0).unwrap().to_bits(), nan.to_bits());
    assert!(!map.is_large());
    assert!(map.insert(u64::MAX, f64::INFINITY).is_none());
    assert!(map.is_large());
    assert_eq!(map.insert(0, 0.0).unwrap().to_bits(), (-0.0f64).to_bits());
    for key in 1..34 {
        assert_eq!(map.remove(&key).unwrap().to_bits(), nan.to_bits());
    }
    assert!(map.is_large());
    assert_eq!(map.remove(&34).unwrap().to_bits(), nan.to_bits());
    assert!(!map.is_large());
    assert_eq!(map.insert(u64::MAX, nan), Some(f64::INFINITY));
    assert_eq!(map.get(&u64::MAX).unwrap().to_bits(), nan.to_bits());
}
