#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::{
    collections::{BTreeMap, VecDeque},
    hint::black_box,
    mem::size_of,
    ptr::drop_in_place,
};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

enum Entries<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Amount {
    who: [u8; 20],
    quantity: u64,
}

#[cfg(not(opaque))]
struct Voters(Entries<[u8; 32], ()>, Entries<[u8; 20], ()>);

// Test whether a non-inlined, potentially unwinding destructor suffices
// for the tree loop. This variant has no implementation of voter cleanup.
#[cfg(opaque)]
struct Voters([u64; 8]);
#[cfg(opaque)]
impl Drop for Voters {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(true));
    }
}

struct Value(Option<Amount>, Entries<Amount, Voters>);
type Key = [u64; 8];

const _: () = {
    assert!(size_of::<Key>() == 64 && size_of::<Value>() == 72);
    assert!(size_of::<Amount>() == 32 && size_of::<Voters>() == 64);
    assert!(size_of::<(Amount, Voters)>() == 96);
};

fn register<K: Ord, V>() {
    black_box(BTreeMap::<K, V>::remove_entry::<K> as *const ());
    black_box(BTreeMap::<K, V>::remove::<K> as *const ());
    black_box(BTreeMap::<K, V>::pop_first as *const ());
    black_box(BTreeMap::<K, V>::pop_last as *const ());
    black_box(std::collections::btree_map::OccupiedEntry::<K, V>::remove_entry as *const ());
}

#[cfg(not(opaque))]
fn consume<K, V>() {
    use std::collections::btree_map::IntoIter;
    black_box(IntoIter::<K, V>::next as *const ());
    black_box(IntoIter::<K, V>::next_back as *const ());
    black_box(drop_in_place::<IntoIter<K, V>> as *const ());
}

fn main() {
    #[cfg(not(opaque))]
    {
        consume::<[u8; 32], ()>();
        black_box(drop_in_place::<Voters> as *const ());
    }
    register::<Key, Value>();
    black_box(drop_in_place::<(Key, Value)> as *const ());
}
