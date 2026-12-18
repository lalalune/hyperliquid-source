#[cfg(test)]
fn borrow(kind: u8, loc: &CodeLine) {
    assert_eq!(
        (kind, loc.file, loc.line, loc.column),
        (0, "l1/src/qtys/impl_wei.rs", 6, 1)
    );
    tests::EVENTS.with(|c| c.set(c.get() + 1));
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    thread_local! {pub static EVENTS:std::cell::Cell<usize>=const {std::cell::Cell::new(0)};}
    fn row(i: u8) -> Row {
        Row {
            user: [i; 20],
            amount: 1 + u64::from(i),
        }
    }
    fn time(i: u32) -> Time {
        Time(std::num::NonZeroI32::new(1).unwrap(), 0, i)
    }
    #[test]
    fn growth_and_order() {
        assert_eq!(std::mem::size_of::<Row>(), 32);
        assert_eq!(std::mem::offset_of!(Row, user), 8);
        assert_eq!(std::mem::size_of::<(Time, Bucket)>(), 40);
        assert_eq!(std::mem::size_of::<Buckets>(), 72);
        for n in [0, 1, 3, 4, 5, 8, 9, 64, 65] {
            let buckets = VecDeque::from([
                (time(0), vec![]),
                (time(1), (0..n).map(row).collect()),
                (time(2), vec![]),
            ]);
            let mut pending = Pending::new();
            for i in 0..n {
                pending.insert([i; 20], (u64::from(i) + 1, 1));
            }
            let out = drain(Buckets::Ring(buckets.into_iter()), &mut pending);
            assert_eq!(out, (0..n).map(row).collect::<Vec<_>>());
            assert!(pending.is_empty());
            assert_eq!(
                out.capacity(),
                if n == 0 { 0 } else { usize::from(n).max(4) }
            );
        }
    }
    #[test]
    fn wrapped_and_tree() {
        for tree in [false, true] {
            let mut q = VecDeque::with_capacity(6);
            for i in 0..5 {
                q.push_back((time(i), vec![]));
            }
            q.drain(..4);
            for i in 5..10 {
                q.push_back((time(i), vec![row(i as u8), row(0)]));
            }
            assert!(!q.as_slices().1.is_empty());
            let batches = if tree {
                Buckets::Tree(q.into_iter().rev().collect::<BTreeMap<_, _>>().into_iter())
            } else {
                Buckets::Ring(q.into_iter())
            };
            let mut pending = Pending::new();
            pending.insert([0; 20], (6, 6));
            for i in 5..10 {
                pending.insert([i; 20], (u64::from(i) + 1, 1));
            }
            let out = drain(batches, &mut pending);
            assert_eq!(
                out,
                (5..10).flat_map(|i| [row(i), row(0)]).collect::<Vec<_>>()
            );
            assert_eq!(out.capacity(), 16);
            assert_eq!(pending.len(), 1);
            assert_eq!(pending.get(&[0; 20]), Some(&(1, 1)));
        }
    }
    #[test]
    fn pending_shortfall_still_emits() {
        EVENTS.with(|c| c.set(0));
        let mut pending = Pending::new();
        pending.insert([1; 20], (1, 2));
        pending.insert([2; 20], (u64::MAX, 0));
        let rows = VecDeque::from([(time(1), vec![row(1), row(2), row(3)])]);
        let out = drain(Buckets::Ring(rows.into_iter()), &mut pending);
        assert_eq!(out, vec![row(1), row(2), row(3)]);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending.get(&[1; 20]), Some(&(0, 1)));
        EVENTS.with(|c| assert_eq!(c.get(), 2));
    }
}
