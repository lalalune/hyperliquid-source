//! Rows of an ordered map that is a sorted ring while it is small and a tree when it is large.
use std::collections::{btree_map, vec_deque};

pub enum Rows<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}

impl<K, V> Iterator for Rows<K, V> {
    type Item = (K, V);

    fn next(&mut self) -> Option<(K, V)> {
        match self {
            Rows::Small(rows) => rows.next(),
            Rows::Large(rows) => rows.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Rows::Small(rows) => rows.size_hint(),
            Rows::Large(rows) => rows.size_hint(),
        }
    }
}

#[inline(never)]
pub fn unrelated(x: &mut [u64]) -> u64 {
    let mut s = 0u64;
    ten_steps!(x, s);
    ten_steps!(x, s);
    ten_steps!(x, s);
    ten_steps!(x, s);
    ten_steps!(x, s);
    ten_steps!(x, s);
    ten_steps!(x, s);
    ten_steps!(x, s);
    #[cfg(feature = "second_set")]
    {
        ten_steps!(x, s);
        ten_steps!(x, s);
        ten_steps!(x, s);
        ten_steps!(x, s);
    }
    s
}
