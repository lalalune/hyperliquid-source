// SPDX-License-Identifier: MIT
// Adapted from RE-008-staking-drain-collect-3d70460.

use std::collections::{btree_map, vec_deque};
type Key = [u8; 20];
#[derive(Ord, PartialOrd, PartialEq, Eq)]
pub struct Time(std::num::NonZeroI32, u32, u32);
#[derive(Debug, PartialEq, Eq)]
pub struct Row {
    amount: u64,
    user: Key,
}
type Bucket = Vec<Row>;
pub enum Buckets {
    Ring(vec_deque::IntoIter<(Time, Bucket)>),
    Tree(btree_map::IntoIter<Time, Bucket>),
}
impl std::iter::FusedIterator for Buckets {}
impl Iterator for Buckets {
    type Item = (Time, Bucket);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(r) => r.next(),
            Self::Tree(t) => t.next(),
        }
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Ring(r) => r.size_hint(),
            Self::Tree(t) => t.size_hint(),
        }
    }
}
type Pending = L1Map<Key, (u64, u64)>;
#[repr(C)]
struct CodeLine {
    file: &'static str,
    line: u32,
    column: u32,
}
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn borrow(kind: u8, location: &CodeLine);
}
#[unsafe(no_mangle)]
pub fn drain(rows: Buckets, pending: &mut Pending) -> Vec<Row> {
    rows.flat_map(|(_, v)| v)
        .inspect(|row| {
            let entry = pending.entry(row.user).or_default();
            entry.0 = entry.0.checked_sub(row.amount).unwrap_or_else(|| {
                borrow(
                    0,
                    &CodeLine {
                        file: "l1/src/qtys/impl_wei.rs",
                        line: 6,
                        column: 1,
                    },
                );
                0
            });
            entry.1 = entry.1.saturating_sub(1);
            if entry.1 == 0 {
                pending.remove(&row.user);
            }
        })
        .collect()
}
