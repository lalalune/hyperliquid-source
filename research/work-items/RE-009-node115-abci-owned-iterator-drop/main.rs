#![allow(dead_code, private_interfaces)]
use std::collections::{btree_map, BTreeMap, VecDeque};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

enum Map<K, V> {
    Tree(BTreeMap<K, V>),
    Small(VecDeque<(K, V)>),
}
enum Owned<K, V> {
    Tree(btree_map::IntoIter<K, V>),
    Small(std::collections::vec_deque::IntoIter<(K, V)>),
}

type Value = (Map<[u8; 20], ([u64; 6], String)>, [u64; 5]);
type Pair = (u64, Value);
type It = Owned<u64, Value>;
/// The same shape over 96-byte rows whose inner rows take 112 bytes.
type Wide = (Map<[u8; 20], ([u64; 8], String)>, [u64; 7]);
type WideIt = Owned<u64, Wide>;

#[no_mangle]
pub static OWNER: unsafe fn(*mut It) = std::ptr::drop_in_place;
#[no_mangle]
pub static WIDE: unsafe fn(*mut WideIt) = std::ptr::drop_in_place;
#[no_mangle]
pub static ROWS: unsafe fn(*mut [Pair]) = std::ptr::drop_in_place;
#[no_mangle]
pub static ITEM: unsafe fn(*mut Pair) = std::ptr::drop_in_place;
#[no_mangle]
pub static MAP: unsafe fn(*mut btree_map::IntoIter<u64, Value>) = std::ptr::drop_in_place;
fn main() {
    std::hint::black_box((OWNER, WIDE));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(n: u64) -> Pair {
        let mut small = VecDeque::new();
        small.push_back(([0; 20], ([0; 6], n.to_string())));
        (n, (Map::Small(small), [0; 5]))
    }

    #[test]
    fn split_deque() {
        assert_eq!(std::mem::size_of::<Pair>(), 80);
        assert_eq!(std::mem::size_of::<([u8; 20], ([u64; 6], String))>(), 96);
        assert_eq!(std::mem::size_of::<(u64, Wide)>(), 96);
        assert_eq!(std::mem::size_of::<([u8; 20], ([u64; 8], String))>(), 112);
        let mut rows = VecDeque::with_capacity(4);
        for i in 0..rows.capacity() {
            rows.push_back(row(i as u64));
        }
        rows.pop_front();
        rows.push_back(row(19));
        assert!(!rows.as_slices().1.is_empty());
        drop(It::Small(rows.into_iter()));
        drop(It::Small(VecDeque::new().into_iter()));
    }

    #[test]
    fn partially_consumed_tree() {
        let mut tree: BTreeMap<_, _> = (0..32).map(row).collect();
        tree.insert(32, (Map::Tree(BTreeMap::new()), [0; 5]));
        let mut iter = tree.into_iter();
        assert_eq!(iter.next().unwrap().0, 0);
        assert_eq!(iter.next_back().unwrap().0, 32);
        drop(It::Tree(iter));
    }
}
