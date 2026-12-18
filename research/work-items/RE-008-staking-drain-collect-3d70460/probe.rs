#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[allow(dead_code)]
mod l1_map;
use l1_map::L1Map;
use std::collections::{btree_map, vec_deque};
type Key = [u8; 20];
#[derive(Ord, PartialOrd, PartialEq, Eq)]
pub struct Time(std::num::NonZeroI32, u32, u32);
#[derive(Debug, PartialEq, Eq)]
pub struct Row {
    amount: u64,
    user: Key,
}
type Bucket = Vec<Row>;
pub enum Buckets {
    Ring(vec_deque::IntoIter<(Time, Bucket)>),
    Tree(btree_map::IntoIter<Time, Bucket>),
}
impl std::iter::FusedIterator for Buckets {}
impl Iterator for Buckets {
    type Item = (Time, Bucket);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(r) => r.next(),
            Self::Tree(t) => t.next(),
        }
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Ring(r) => r.size_hint(),
            Self::Tree(t) => t.size_hint(),
        }
    }
}
type Pending = L1Map<Key, (u64, u64)>;
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn borrow(kind: u8, location: &'static std::panic::Location<'static>);
}
#[unsafe(no_mangle)]
pub fn drain(rows: Buckets, pending: &mut Pending) -> Vec<Row> {
    rows.flat_map(|(_, v)| v)
        .inspect(|row| {
            let entry = pending.entry(row.user).or_default();
            entry.0 = entry.0.checked_sub(row.amount).unwrap_or_else(|| {
                borrow(0, std::panic::Location::caller());
                0
            });
            entry.1 = entry.1.saturating_sub(1);
            if entry.1 == 0 {
                pending.remove(&row.user);
            }
        })
        .collect()
}

#[cfg(test)]
fn borrow(kind: u8, _location: &'static std::panic::Location<'static>) {
    assert_eq!(kind, 0);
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
