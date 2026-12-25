//! Row of a token in a sorted map, built on first use (node #115, 0x2421210).
//! Names are inferred. Static reconstruction. MIT.
#![allow(dead_code)]
use base::{Class, Meta};
use l1_map::{Entry, L1Map};
use std::hint::black_box;

mod l1_map;
#[path = "l1/src/spot_meta.rs"]
mod spot_meta;

#[cfg(not(test))]
#[global_allocator]
static ALLOC: base::Jemalloc = base::Jemalloc;

/// Powers of ten by repeated multiplication, as in the node's table at `0x7cab68`.
const fn powers() -> [f64; 256] {
    let mut table = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        table[i] = table[i - 1] * 10.0;
        i += 1;
    }
    table
}
static POWERS: [f64; 256] = powers();

#[inline]
fn float(units: u64, digits: u8) -> f64 {
    units as f64 / POWERS[digits as usize]
}

#[derive(Debug, PartialEq)]
pub enum Id {
    Zero(usize),
    One(usize),
}

/// The declaration order sets the order of the stores.
#[derive(Debug, PartialEq)]
pub struct Row {
    name: String,
    id: Id,
    x: f64,
    y: f64,
    n: u64,
    o1: Option<u64>,
    o2: Option<u64>,
    o3: Option<u64>,
    o4: Option<u64>,
}

impl Row {
    #[inline]
    fn new(token: usize, meta: &Meta) -> Row {
        let name = base::token_name(token);
        let id = if meta.classes.class(token) == Class::A { Id::One(token) } else { Id::Zero(token) };
        let zero = float(0, spot_meta::token(meta, token).wei);
        Row { name, id, x: zero, y: zero, n: 0, o1: None, o2: None, o3: None, o4: None }
    }
}

#[inline(never)]
pub fn token_row<'a>(entry: Entry<'a, usize, Row>, token: &usize, meta: &Meta) -> &'a mut Row {
    match entry {
        Entry::Occupied(entry) => entry.into_mut(),
        Entry::Vacant(entry) => entry.insert(Row::new(*token, meta)),
    }
}

/// Other users of the map, so that its insertions stay out of line.
#[inline(never)]
pub fn first(map: &mut L1Map<usize, Row>, token: usize, meta: &Meta) {
    token_row(map.entry(token), &token, meta).n += 1;
}
#[inline(never)]
pub fn second(map: &mut L1Map<usize, Row>, token: usize, a: Row, b: Row) {
    if let Entry::Vacant(entry) = map.entry(token) {
        black_box(entry.insert(a));
    }
    if let Entry::Vacant(entry) = map.entry(token + 1) {
        black_box(entry.insert(b));
    }
}

fn main() {
    black_box(token_row as for<'a, 'b, 'c> fn(Entry<'a, usize, Row>, &'b usize, &'c Meta) -> &'a mut Row);
    black_box(first as fn(&mut L1Map<usize, Row>, usize, &Meta));
    black_box(second as fn(&mut L1Map<usize, Row>, usize, Row, Row));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn meta(tokens: usize) -> Meta {
        let token = || base::Token { prefix: [0; 9], size: 2, wei: 8, tail: [0; 270] };
        Meta { spots: vec![], tokens: (0..tokens).map(|_| token()).collect(), gap: [0; 3], classes: base::Classes(vec![5]) }
    }
    #[test]
    fn layout() {
        assert_eq!((size_of::<Row>(), size_of::<(usize, Row)>(), size_of::<base::Token>()), (0x80, 0x88, 0x158));
        assert_eq!((offset_of!(Row, id), offset_of!(Row, o1), offset_of!(Row, o4)), (0, 0x10, 0x40));
        assert_eq!((offset_of!(Row, name), offset_of!(Row, x), offset_of!(Row, y), offset_of!(Row, n)), (0x50, 0x68, 0x70, 0x78));
        assert_eq!((offset_of!(Meta, tokens), offset_of!(Meta, classes)), (0x18, 0x48));
    }
    #[test]
    fn builds_once_and_keeps_the_row() {
        let (meta, mut map) = (meta(100), L1Map::new());
        // The map changes from a deque to a tree on the way.
        for _ in 0..3 {
            for token in (0..100).rev() {
                first(&mut map, token, &meta);
            }
        }
        assert!(map.is_large());
        for (token, row) in map.iter() {
            let id = if *token == 5 { Id::Zero(5) } else { Id::One(*token) };
            let want = Row { name: format!("#{token}"), id, x: 0.0, y: 0.0, n: 3, o1: None, o2: None, o3: None, o4: None };
            assert_eq!(*row, want);
        }
    }
    #[test]
    fn a_present_row_needs_no_metadata() {
        let mut map = L1Map::new();
        first(&mut map, 1, &meta(2));
        first(&mut map, 1, &meta(0));
        assert_eq!(map.get(&1).unwrap().n, 2);
    }
    #[test]
    #[should_panic]
    fn unknown_token() {
        first(&mut L1Map::new(), 2, &meta(2));
    }
}
