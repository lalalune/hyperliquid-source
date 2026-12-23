// SPDX-License-Identifier: MIT
// Adapted from RE-007-risk-builtin-tier-aligned (MIT), retaining its pinned tiers.rs.
// The extra occupied case and final-row reader are compilation context hypotheses.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::{btree_map::Entry, BTreeMap, VecDeque};
use std::num::NonZeroU8;
use std::sync::LazyLock;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use tiers::Value as Row;

enum Table {
    Small(VecDeque<(u64, Row)>),
    Large(BTreeMap<u64, Row>),
}

#[inline(never)]
fn convert(mut rows: Vec<(u64, Row)>) -> Table {
    tiers::sort_rows(&mut rows);
    rows.dedup_by(|a, b| {
        if a.0 == b.0 {
            std::mem::swap(&mut a.1, &mut b.1);
            true
        } else {
            false
        }
    });
    finish(rows)
}

#[inline(always)]
fn finish(rows: Vec<(u64, Row)>) -> Table {
    if rows.len() > 64 {
        Table::Large(rows.into_iter().collect())
    } else {
        let mut d = VecDeque::from(rows);
        d.shrink_to_fit();
        Table::Small(d)
    }
}

fn iter(
    tree: BTreeMap<u64, Row>,
) -> Result<std::collections::btree_map::IntoIter<u64, Row>, std::convert::Infallible> {
    Ok(tree.into_iter())
}

fn rows(tree: BTreeMap<u64, Row>) -> Vec<(u64, Row)> {
    let Ok(it) = iter(tree);
    it.collect()
}
// The initializer always calls this on a fresh tree, so only the vacant
// edge is reachable from the observed construction loop.
fn add(m: &mut BTreeMap<u64, Row>, value: Row) {
    match m.entry(0) {
        Entry::Vacant(slot) => {
            slot.insert(value);
        }
        Entry::Occupied(mut slot) => {
            slot.insert(value);
        }
    }
}

static BUILTINS: LazyLock<[Table; 256]> = LazyLock::new(|| {
    let mut tables = [const { Table::Small(VecDeque::new()) }; 256];
    for id in 1u8..=255 {
        let mut m = BTreeMap::new();
        let value = Row {
            leverage: NonZeroU8::new(id).unwrap(),
            deduction: 0,
            upper: None,
        };
        add(&mut m, value);
        tables[id as usize] = convert(rows(m));
    }
    tables
});

// Retain the nonempty insertion and a second iterator specialization.
fn more(m: &mut BTreeMap<u64, Row>, k: u64, v: Row) {
    m.insert(k, v);
}

fn grow(a: BTreeMap<u8, u8>) -> Vec<(u8, u8)> {
    a.into_iter().collect()
}

fn trim(d: &mut VecDeque<(u64, Row)>, len: usize) {
    d.shrink_to(len)
}

// A separate consumer exercises the upper boundary of construction.
#[inline(never)]
fn check_row(t: &Table, id: usize) {
    let Table::Small(d) = t else { panic!() };
    let (key, row) = d.front().unwrap();
    assert!(
        *key == 0 && row.leverage.get() as usize == id && row.deduction == 0 && row.upper.is_none()
    );
}

// Retain another map user so the same build can compare the nested deduplication.
fn remove(m: &mut BTreeMap<u64, Row>, k: u64) -> Option<Row> {
    m.remove(&k)
}

fn main() {
    std::hint::black_box(remove as *const ());
    check_row(&BUILTINS[255], 255);
    std::hint::black_box(trim as *const ());
    std::hint::black_box((&*BUILTINS, more as *const (), grow as *const ()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_zero_and_255_replacements() {
        let Table::Small(zero) = &BUILTINS[0] else {
            panic!()
        };
        assert_eq!(zero.len(), 0);
        assert_eq!(zero.capacity(), 0);
        for (i, table) in BUILTINS.iter().enumerate().skip(1) {
            let Table::Small(entries) = table else {
                panic!()
            };
            assert_eq!(entries.len(), 1);
            check_row(table, i);
        }
    }

    #[test]
    fn model_only_existing_key_is_replaced() {
        let mut map = BTreeMap::new();
        for value in [1, 49, 50, 255] {
            add(
                &mut map,
                Row {
                    leverage: NonZeroU8::new(value).unwrap(),
                    deduction: 0,
                    upper: None,
                },
            );
            assert_eq!(map.len(), 1);
            assert_eq!(map[&0].leverage.get(), value);
        }
    }
}
