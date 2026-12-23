//! RE-007 #3916, node 115. MIT. Owned (key, state) pairs from the prune filter.
//! Layout adapted from RE-002-rayon-stack-strides. Synthetic inputs only.
use rayon::prelude::*;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Key = [u8; 20];
type Pair<'a> = (&'a Key, &'a [u64; 11]);
#[inline(never)]
fn empty_keys(items: Vec<Pair<'_>>) -> Vec<Key> {
    items
        .into_par_iter()
        .filter_map(|(key, state)| (state[10] == 0 && state[7] == 0).then_some(*key))
        .collect()
}
fn main() {
    company::keep();
    for n in [0, 1, 2, 3, 4, 5, 15, 16, 17, 63, 64, 65, 1025] {
        let mut rows = Vec::new();
        for i in 0..n {
            let mut key = [0u8; 20];
            key[..8].copy_from_slice(&(i as u64).to_le_bytes());
            key[19] = (i as u8).wrapping_mul(13);
            let mut row = [u64::MAX; 11];
            row[7] = if i % 3 == 1 { 1 << 63 } else { 0 };
            row[10] = if i % 3 == 2 { 1 } else { 0 };
            rows.push((key, row));
        }
        let got = empty_keys(rows.iter().map(|(k, v)| (k, v)).collect());
        assert_eq!(got, rows.iter().step_by(3).map(|r| r.0).collect::<Vec<_>>());
        assert_eq!(
            got.iter()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            got.len()
        );
        println!("pairs {n} retained {}", got.len());
    }
}
// Two list users adapted from RE-012-node115-tcp-write-polls/cleanup-tail.
// Keep list destruction separate from the join in this small build.
mod company {
    use std::collections::LinkedList;
    use std::hint::black_box;
    #[inline(never)]
    pub fn ll0(n: usize) -> usize {
        let mut l: LinkedList<Vec<[u8; 1]>> = LinkedList::new();
        for _ in 0..n {
            l.push_back(Vec::new());
        }
        let mut m = LinkedList::new();
        m.push_front(vec![[0; 1]; n]);
        l.append(&mut m);
        l.len()
    }
    #[inline(never)]
    pub fn ll1(n: usize) -> usize {
        let mut l: LinkedList<Vec<[u16; 2]>> = LinkedList::new();
        for _ in 0..n {
            l.push_back(Vec::new());
        }
        let mut m = LinkedList::new();
        m.push_front(vec![[0; 2]; n]);
        l.append(&mut m);
        l.len()
    }
    pub fn keep() {
        black_box([ll0 as *const (), ll1 as *const ()]);
    }
}
