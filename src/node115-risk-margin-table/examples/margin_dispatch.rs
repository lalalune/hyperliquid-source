//! #115 margin comparison, 0x38b5600. Preserve the original partition
//! proof's pinned source and reuse its real two-representation range.
#[allow(dead_code)]
#[path = "../main.rs"]
mod model;

use model::{Iter, MarginTable, SmallMap, Tier};
use std::collections::VecDeque;
use std::ops::Bound::{Included, Unbounded};

impl<'a, K, V> Clone for Iter<'a, K, V> {
    fn clone(&self) -> Self {
        match self {
            Self::Large(it) => Self::Large(it.clone()),
            Self::Small(it) => Self::Small(it.clone()),
        }
    }
}

impl MarginTable {
    #[inline(always)]
    fn covering_limit(&self, k: u64) -> u8 {
        self.tiers
            .range((Unbounded, Included(k)))
            .next_back()
            .unwrap()
            .1
            .lev
    }
}

/// Return 0 when A never exceeds B, 1 when A exceeds B and never falls
/// below it, and 2 when they cross. The dispatch suffix at 0x38b576e
/// matches outside four call operands (RE-007-node115-part-risk-38-proof).
#[inline(never)]
pub fn compare(a: &MarginTable, b: &MarginTable) -> u8 {
    // A completed left scan retires its iterator (tag 3 at 0x38b590b and
    // 0x38b5931). Restart from the original pair for the opposite test.
    #[derive(Clone)]
    struct Pass<L, R> {
        left: Option<L>,
        right: Option<R>,
    }

    use std::ops::ControlFlow::{self, Break, Continue};

    impl<L: Iterator<Item = (u8, u8)>, R: Iterator<Item = (u8, u8)>> Pass<L, R> {
        #[inline(always)]
        fn scan(
            &mut self,
            pred: impl Fn((), (u8, u8)) -> ControlFlow<()> + Copy,
        ) -> ControlFlow<()> {
            if let Some(left) = &mut self.left {
                left.try_fold((), pred)?;
                self.left = None;
            }
            if let Some(right) = &mut self.right {
                right.try_fold((), pred)?;
            }
            Continue(())
        }
    }
    let pairs = Pass {
        left: Some(a.tiers.iter().map(|(k, v)| (v.lev, b.covering_limit(*k)))),
        right: Some(b.tiers.iter().map(|(k, v)| (a.covering_limit(*k), v.lev))),
    };
    if pairs
        .clone()
        .scan(|(), (x, y)| if x <= y { Continue(()) } else { Break(()) })
        .is_continue()
    {
        0
    } else if pairs
        .clone()
        .scan(|(), (x, y)| if x >= y { Continue(()) } else { Break(()) })
        .is_continue()
    {
        1
    } else {
        2
    }
}

fn main() {
    let a = table(&[(0, 128), (u64::MAX, 1)], true);
    let b = table(&[(0, 128), (u64::MAX - 1, 127)], false);
    println!(
        "{}",
        compare(std::hint::black_box(&a), std::hint::black_box(&b))
    );
}

fn table(rows: &[(u64, u8)], flat: bool) -> MarginTable {
    let entries = rows.iter().map(|&(k, lev)| (k, Tier { w: [0; 3], lev }));
    let tiers = if flat {
        let mut deque = VecDeque::with_capacity(rows.len());
        // Start the live range at the last slot so a second row wraps.
        for _ in 1..deque.capacity() {
            deque.push_back((0, Tier { w: [0; 3], lev: 1 }));
            deque.pop_front();
        }
        deque.extend(entries);
        if rows.len() > 1 {
            assert!(!deque.as_slices().1.is_empty());
        }
        SmallMap::Small(deque)
    } else {
        SmallMap::Large(entries.collect())
    };
    MarginTable {
        w: [0; 2],
        tiers: Box::new(tiers),
    }
}

#[test]
fn restart_on_wrapped_and_tree_bounds() {
    for a in [false, true] {
        for b in [false, true] {
            let compare_rows = |x: &[(u64, u8)], y: &[(u64, u8)]| {
                let (lhs, rhs) = (table(x, a), table(y, b));
                let result = compare(&lhs, &rhs);
                assert_eq!(result, model::compare(&lhs, &rhs));
                result
            };
            assert_eq!(compare_rows(&[], &[]), 0);
            let left = &[(0, 128), (u64::MAX, 1)];
            // Only the right-hand breakpoint proves A > B. Restarting
            // the left scan discovers A < B at the inclusive final key.
            let right = &[(0, 128), (u64::MAX - 1, 127)];
            assert_eq!(compare_rows(left, right), 2);
            assert_eq!(compare_rows(right, left), 2);
            assert_eq!(compare_rows(&[(0, 128)], right), 1);
            assert_eq!(compare_rows(right, &[(0, 128)]), 0);
            assert_eq!(compare_rows(left, left), 0);
        }
    }
}
