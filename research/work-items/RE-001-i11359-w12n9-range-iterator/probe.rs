// SPDX-License-Identifier: MIT
use std::collections::{btree_map, vec_deque};
pub type Row = (u64, (usize, usize));
pub enum Range<'a> {
    Empty,
    Ring(vec_deque::Iter<'a, Row>),
    Tree(btree_map::Range<'a, u64, (usize, usize)>),
}
#[no_mangle]
pub fn next_row<'a>(range: &mut Range<'a>) -> Option<(&'a u64, &'a (usize, usize))> {
    match range {
        Range::Empty => None,
        Range::Ring(rows) => rows.next().map(|row| (&row.0, &row.1)),
        Range::Tree(rows) => rows.next(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    fn check(mut range: Range<'_>, expected: &[Row]) {
        for row in expected {
            let (key, value) = next_row(&mut range).expect("missing row");
            assert_eq!((*key, *value), *row);
        }
        for _ in 0..3 { assert_eq!(next_row(&mut range), None); }
    }
    #[test]
    fn empty_and_layout() {
        assert_eq!(std::mem::size_of::<Range>(), 56);
        assert_eq!(std::mem::size_of::<Row>(), 24);
        check(Range::Empty, &[]);
        check(Range::Tree(BTreeMap::new().range(..)), &[]);
        check(Range::Ring(VecDeque::new().iter()), &[]);
    }
    #[test]
    fn ring_all_wraps_and_duplicate_endpoints() {
        let mut wrapped_cases = 0;
        for capacity in [1, 2, 3, 7, 16, 31] {
            for head in 0..capacity {
                for len in 0..=capacity {
                    let mut q = VecDeque::with_capacity(capacity);
                    for _ in 0..head { q.push_back((0,(0,0))); }
                    for _ in 0..head { q.pop_front(); }
                    let expected: Vec<Row> = (0..len).map(|i| ((i/2) as u64,(i, !i))).collect();
                    q.extend(expected.iter().copied());
                    if !q.as_slices().0.is_empty() && !q.as_slices().1.is_empty() { wrapped_cases += 1; }
                    check(Range::Ring(q.iter()), &expected);
                }
            }
        }
        assert!(wrapped_cases > 0, "wrap controls must actually wrap");
        let q = VecDeque::from([(0,(3,5)),(u64::MAX,(7,11))]);
        check(Range::Ring(q.iter()), &[(0,(3,5)),(u64::MAX,(7,11))]);
    }
    #[test]
    fn tree_internal_successors_and_range_end() {
        // Large enough to cross internal nodes and repeatedly descend; synthetic data only.
        for n in [1, 11, 12, 143, 2048] {
            let map: BTreeMap<u64,(usize,usize)> = (0..n).rev().map(|i| (i as u64*2,(i, !i))).collect();
            for (lo,hi) in [(0,0),(0,1),(0,n),(n/3,n*2/3),(n-1,n),(n,n)] {
                let expected: Vec<Row> = (lo..hi).map(|i| (i as u64*2,(i,!i))).collect();
                check(Range::Tree(map.range(lo as u64*2..hi as u64*2)), &expected);
            }
        }
        let map = BTreeMap::from([(0,(1,2)),(1<<63,(3,4)),(u64::MAX,(5,6))]);
        check(Range::Tree(map.range((1<<63)..=u64::MAX)), &[(1<<63,(3,4)),(u64::MAX,(5,6))]);
    }
    #[test]
    fn row_identity_and_no_payload_interpretation() {
        let q=VecDeque::from([(4,(usize::MAX,0)),(4,(0,usize::MAX))]);
        let mut r=Range::Ring(q.iter());
        for row in &q {
            let (k,v)=next_row(&mut r).unwrap();
            assert!(std::ptr::eq(k,&row.0));
            assert!(std::ptr::eq(v,&row.1));
        }
    }
}
