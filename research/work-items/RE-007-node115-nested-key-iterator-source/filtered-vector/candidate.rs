#![forbid(unsafe_code)]
use node115_oracle_nested_keys::{Address, Map};
use std::collections::{btree_map, vec_deque};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
#[derive(Debug, PartialEq)]
pub struct Row {
    address: Address,
    key: u64,
}

pub enum Cursor<'a, K, V> {
    Tree(btree_map::Iter<'a, K, V>),
    Ring(vec_deque::Iter<'a, (K, V)>),
}

impl<'a, K, V> From<&'a Map<K, V>> for Cursor<'a, K, V> {
    fn from(map: &'a Map<K, V>) -> Self {
        match map {
            Map::Tree(t) => Self::Tree(t.iter()),
            Map::Ring(r) => Self::Ring(r.iter()),
        }
    }
}

impl<'a, K, V> Iterator for Cursor<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Tree(t) => t.next(),
            Self::Ring(r) => r.next().map(|(k, v)| (k, v)),
        }
    }
}

#[repr(C)]
pub struct Child<'a> {
    rows: Cursor<'a, u64, u64>,
    wanted: &'a u64,
    address: Address,
}
impl Child<'_> {
    fn take_match(&mut self) -> Option<Row> {
        let (&key, _) = self.rows.find(|(_, v)| *v == self.wanted)?;
        Some(Row {
            address: self.address,
            key,
        })
    }
}
#[repr(C)]
pub struct Walk<'a> {
    outer: Cursor<'a, Address, Map<u64, u64>>,
    wanted: &'a u64,
    active: Option<Child<'a>>,
    extra: Child<'a>,
}
const _: () = assert!(size_of::<Walk>() == 0x120 && size_of::<Row>() == 32);

impl Iterator for Walk<'_> {
    type Item = Row;
    #[inline(never)]
    fn next(&mut self) -> Option<Row> {
        loop {
            if let Some(row) = self.active.as_mut().and_then(Child::take_match) {
                return Some(row);
            }
            let Some((&address, rows)) = self.outer.next() else {
                self.active = None;
                return self.extra.take_match();
            };
            self.active = Some(Child {
                rows: rows.into(),
                address,
                wanted: self.wanted,
            });
        }
    }
}

#[inline(never)]
pub fn collect_rows(it: Walk) -> Vec<Row> {
    it.collect()
}

// Keep the general reserve path shared across element layouts.
fn reserve_bytes(v: &mut Vec<u8>, count: usize) {
    v.reserve(count)
}
fn main() {
    std::hint::black_box(reserve_bytes as fn(&mut Vec<u8>, usize));
    std::hint::black_box(collect_rows as fn(Walk) -> Vec<Row>);
}

#[test]
fn growth_and_selections() {
    use node115_oracle_nested_keys::{FilterCursor, filtered_keys};
    for count in [0, 1, 3, 4, 5, 8, 9, 17] {
        for tree in [false, true] {
            let rows = (0..count).map(|i| (i, i % 3));
            let m = if tree {
                Map::Tree(rows.collect())
            } else {
                Map::Ring(rows.collect())
            };
            let outer = Map::Tree([([2; 20], m)].into_iter().collect());
            let Map::Tree(ref t) = outer else {
                unreachable!()
            };
            let rows = &t[&[2; 20]];
            let walk = Walk {
                outer: (&outer).into(),
                wanted: &1,
                active: Some(Child {
                    rows: rows.into(),
                    wanted: &0,
                    address: [1; 20],
                }),
                extra: Child {
                    rows: rows.into(),
                    wanted: &2,
                    address: [3; 20],
                },
            };
            let actual = collect_rows(walk);
            let expected: Vec<_> = filtered_keys(
                Some(FilterCursor {
                    address: [1; 20],
                    rows,
                    wanted: 0,
                }),
                &outer,
                1,
                Some(FilterCursor {
                    address: [3; 20],
                    rows,
                    wanted: 2,
                }),
            )
            .map(|r| Row {
                address: r.address,
                key: r.key,
            })
            .collect();
            assert_eq!(actual, expected);
            assert_eq!(actual.len(), count as usize);
            assert_eq!(
                actual.capacity(),
                if count == 0 {
                    0
                } else {
                    actual.len().next_power_of_two().max(4)
                }
            );
        }
    }
}
