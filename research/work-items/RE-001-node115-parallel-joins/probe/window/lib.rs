//! A user's recent values: a queue while there are few, a map when there are many.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

/// A value with an optional number and seven words, 64 bytes.
#[derive(Clone, Copy)]
pub struct Value {
    pub id: Option<u32>,
    pub words: [u64; 7],
}

pub enum Window<V> {
    Map(BTreeMap<u64, V>),
    Queue(VecDeque<(u64, V)>),
}

pub enum Iter<'a, V> {
    Map(btree_map::Iter<'a, u64, V>),
    Queue(vec_deque::Iter<'a, (u64, V)>),
}

impl<V> Window<V> {
    #[inline]
    pub fn iter(&self) -> Iter<'_, V> {
        match self {
            Window::Map(map) => Iter::Map(map.iter()),
            Window::Queue(queue) => Iter::Queue(queue.iter()),
        }
    }
}

impl<'a, V> Iterator for Iter<'a, V> {
    type Item = (&'a u64, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Iter::Map(iter) => iter.next(),
            Iter::Queue(iter) => iter.next().map(|(key, value)| (key, value)),
        }
    }
}

/// A map value of 120 bytes that starts with the window.
pub struct Account {
    pub recent: Window<Value>,
    pub rest: [u64; 11],
}

/// A user and the values the scan keeps.
pub type Row = ([u8; 20], Vec<(u64, Value)>);

/// Appends one row.
pub fn push_row(list: &mut Vec<Row>, row: Row) {
    list.push(row)
}
