//! Bulk map construction at 0x2da0580, 0x2dacaf0 and the failure branch at 0x27e3269.
use node115_base::l1_map::L1Map;
use std::cell::Cell;

#[test]
fn both_sort_paths_preserve_pairs_and_switch_after_sixty_four() {
    for len in [0, 1, 2, 20, 21, 63, 64, 65, 257] {
        let mut rows = Vec::with_capacity(512);
        rows.extend((0..len).rev().map(|k: u64| (k, -(k as f64))));
        let map = L1Map::from_unique_rows(rows).unwrap();
        assert_eq!(map.len() as u64, len);
        assert_eq!(map.is_large(), len > 64);
        if let L1Map::Small(ring) = &map {
            assert_eq!(ring.capacity(), ring.len());
        }
        for (index, (k, v)) in map.iter().enumerate() {
            assert_eq!(*k, index as u64);
            assert_eq!(v.to_bits(), (-(index as f64)).to_bits());
        }
    }
}

#[test]
fn separated_duplicates_reject_every_row_and_release_each_value_once() {
    struct Tracked<'a>(&'a Cell<u32>);
    impl Drop for Tracked<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }
    for len in [2, 20, 21, 64, 65, 256] {
        let drops = (0..len).map(|_| Cell::new(0)).collect::<Vec<_>>();
        let mut rows = drops
            .iter()
            .enumerate()
            .map(|(k, c)| (k, Tracked(c)))
            .collect::<Vec<_>>();
        rows[len - 1].0 = 0;
        assert!(L1Map::from_unique_rows(rows).is_none());
        assert!(drops.iter().all(|d| d.get() == 1));
    }
}

#[test]
fn wide_rows_use_a_tree_unless_empty() {
    type Map = L1Map<[u64; 22], [u64; 16]>;
    assert_eq!(std::mem::size_of::<([u64; 22], [u64; 16])>(), 304);
    assert!(
        !Map::from_unique_rows(Vec::with_capacity(3))
            .unwrap()
            .is_large()
    );
    let one = Map::from_unique_rows(vec![([0; 22], [9; 16])]).unwrap();
    assert!(one.is_large());
    assert_eq!(one.get(&[0; 22]), Some(&[9; 16]));
    assert!(Map::from_unique_rows(vec![([1; 22], [9; 16]), ([1; 22], [0; 16])]).is_none());
}

#[test]
fn reading_stops_at_the_end_marker_independently_of_the_hint() {
    for hint in [None, Some(0), Some(1), Some(usize::MAX)] {
        for len in [0, 1, 64, 65] {
            let mut source = (0..len).rev();
            let mut calls = 0;
            let map = L1Map::read_rows(
                hint,
                || {
                    calls += 1;
                    assert!(calls <= len + 1);
                    Ok(source.next().map(|k| (k, k + 10)))
                },
                |message| message,
            )
            .unwrap();
            assert_eq!(calls, len + 1);
            assert_eq!(map.len(), len);
            assert_eq!(map.is_large(), len > 64);
            for k in 0..len {
                assert_eq!(map.get(&k), Some(&(k + 10)));
            }
        }
    }
}

#[test]
fn only_completed_rows_can_report_a_duplicate() {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    struct Value<'a>(&'a Cell<usize>);
    impl Drop for Value<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    for end in ["duplicate key", "truncated value", "panic"] {
        let drops = [const { Cell::new(0) }; 4];
        let mut keys = [9, 3, 9, 4].into_iter().zip(&drops);
        let mut calls = 0;
        let result = catch_unwind(AssertUnwindSafe(|| {
            L1Map::read_rows(
                Some(1),
                || {
                    calls += 1;
                    if let Some((key, counter)) = keys.next() {
                        return Ok(Some((key, Value(counter))));
                    }
                    match end {
                        "panic" => panic!("decoder unwound"),
                        "truncated value" => Err(end),
                        _ => Ok(None),
                    }
                },
                |message| message,
            )
        }));
        assert_eq!(calls, 5);
        assert!(drops.iter().all(|counter| counter.get() == 1));
        if end == "panic" {
            assert!(result.is_err());
        } else {
            assert_eq!(result.unwrap().err(), Some(end));
        }
    }
}
