//! The joins at 0x26a1e90 and 0x4e44ef0 take 40-byte and 24-byte elements.
use node115_base::runtime_utils::zip_equal;
use std::cell::RefCell;
use std::panic::{AssertUnwindSafe, catch_unwind};

#[test]
fn pairs_by_position_preserving_nested_allocations() {
    type Left = ([u8; 32], u64);
    type Right = Vec<[u64; 8]>;
    assert_eq!(size_of::<(Left, Right)>(), 64);

    let empty = zip_equal::<Left, Right>(Vec::with_capacity(2), vec![]);
    assert!(empty.is_empty());
    let left = vec![([9; 32], 1), ([2; 32], 0), ([9; 32], 1)];
    let right = vec![vec![[7; 8]], vec![], vec![[8; 8], [4; 8]]];
    let ptr = right[2].as_ptr();
    let pairs = zip_equal(left, right);
    assert_eq!(pairs[0], (([9; 32], 1), vec![[7; 8]]));
    assert_eq!(pairs[1], (([2; 32], 0), vec![]));
    assert_eq!(pairs[2], (([9; 32], 1), vec![[8; 8], [4; 8]]));
    assert_eq!(pairs[2].1.as_ptr(), ptr);
}

#[test]
fn unequal_lengths_panic_and_release_right_then_left_in_full() {
    struct Tracked<'a>(usize, &'a RefCell<Vec<usize>>);
    impl Drop for Tracked<'_> {
        fn drop(&mut self) {
            self.1.borrow_mut().push(self.0);
        }
    }
    for (m, n) in [(0, 1), (1, 0), (2, 3), (3, 2)] {
        let drops = RefCell::new(vec![]);
        let left = (0..m).map(|i| Tracked(i, &drops)).collect();
        let right = (m..m + n).map(|i| vec![Tracked(i, &drops)]).collect();
        let failure = catch_unwind(AssertUnwindSafe(|| zip_equal(left, right)));
        assert!(failure.is_err());
        assert_eq!(*drops.borrow(), (m..m + n).chain(0..m).collect::<Vec<_>>());
    }
}
