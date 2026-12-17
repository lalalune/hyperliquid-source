use node115_wrapped_u64_search::{probe, Search};

#[test]
fn geometry_refusal_edges() {
    assert_eq!(probe(&[], 33, 0, 0), None);
    assert_eq!(probe(&[], usize::MAX, 0, 0), None);
    assert_eq!(probe(&[], 0, 0, 0), Some(Search { status: 1, index: 0 }));
    assert_eq!(probe(&[], 0, 1, 0), None);
    assert_eq!(probe(&[], 4, 8, 0), None);
    assert_eq!(probe(&[], 4, usize::MAX, 0), None);
    assert_eq!(probe(&[1, 2, 3], 2, 0, 2), None);
    assert_eq!(probe(&[2, 1, 3, 4], 4, 0, 2), None);
    assert_eq!(probe(&[1, 3, 2, 4], 4, 0, 2), None);
    assert_eq!(probe(&[1, 2, 4, 3], 4, 0, 2), None);
    let keys: Vec<u64> = (0..32).map(|i| i * 10).collect();
    assert_eq!(probe(&keys, 32, 63, 10), Some(Search { status: 0, index: 1 }));
    assert_eq!(probe(&keys, 32, 64, 10), None);
}

#[test]
fn head_periodicity_and_pivot_boundaries() {
    let keys = [0, 5, 5, 10, 20, 20, u64::MAX];
    let capacity = 10;
    for head in 0..capacity {
        for needle in [0, 1, 5, 9, 10, 15, 20, u64::MAX - 1, u64::MAX] {
            let a = probe(&keys, capacity, head, needle).unwrap();
            let b = probe(&keys, capacity, head + capacity, needle).unwrap();
            assert_eq!(a, b, "head={head} needle={needle}");
        }
    }

    assert_eq!(
        probe(&keys, 10, 7, 10),
        Some(Search { status: 0, index: 3 })
    );
    assert_eq!(
        probe(&keys, 10, 5, 20),
        Some(Search { status: 0, index: 5 })
    );
    assert_eq!(
        probe(&keys, 10, 5, 5),
        Some(Search { status: 0, index: 2 })
    );
}

#[test]
fn exhaustive_small_geometries_match_sorted_span_contract() {
    for capacity in 1..=6usize {
        for len in 0..=capacity {
            let keys: Vec<u64> = (0..len).map(|i| (i as u64) * 3 + 2).collect();
            for head in 0..(2 * capacity) {
                for needle in 0..=((len as u64) * 3 + 4) {
                    let got = probe(&keys, capacity, head, needle).unwrap();
                    match keys.binary_search(&needle) {
                        Ok(idx) => assert_eq!(got, Search { status: 0, index: idx }),
                        Err(pos) => assert_eq!(got, Search { status: 1, index: pos }),
                    }
                }
            }
        }
    }
}
