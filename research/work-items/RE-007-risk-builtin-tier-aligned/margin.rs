// SPDX-License-Identifier: MIT
// Extends RE-007-risk-builtin-tier-init, adapted from RE-002-i3929-elf-margin-init and RE-001-node115-l1-margin-closure.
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
fn add(m: &mut BTreeMap<u64, Row>, value: Row) {
    if let Entry::Vacant(e) = m.entry(0u64) {
        e.insert(value);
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

fn main() {
    std::hint::black_box(trim as *const ());
    std::hint::black_box((&*BUILTINS, more as *const (), grow as *const ()));
}
