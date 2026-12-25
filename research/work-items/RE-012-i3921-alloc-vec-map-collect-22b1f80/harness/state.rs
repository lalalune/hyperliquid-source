// SPDX-License-Identifier: MIT
//! Layout model of node 115 0x22b1f80 (416 B): alloc SpecFromIterNested::from_iter for
//! Map<vec::IntoIter<T>, F> where T is a 0x88-byte value without drop glue and F wraps it as
//! (0u64, T), a 0x90-byte element. The sizes differ, so std does not collect in place: it allocates a
//! new buffer, moves each element through a stack temporary, and frees the source buffer.
//! Only the sizes, the alignment (8), the zero head word and the absence of drop glue are binary-backed;
//! the element types and the mapping function are stand-ins.

pub struct Row { pub words: [u64; 17] }

pub fn wrap(row: Row) -> (u64, Row) { (0, row) }

/// Two callers of one from_iter instance keep it out of line, as in node 115.
#[inline(never)]
pub fn collect_rows(rows: Vec<Row>) -> Vec<(u64, Row)> { rows.into_iter().map(wrap).collect() }

#[inline(never)]
pub fn count_rows(rows: Vec<Row>) -> usize {
    let wrapped: Vec<(u64, Row)> = rows.into_iter().map(wrap).collect();
    wrapped.len()
}

pub fn call() -> usize {
    let a: fn(Vec<Row>) -> Vec<(u64, Row)> = std::hint::black_box(collect_rows);
    let b: fn(Vec<Row>) -> usize = std::hint::black_box(count_rows);
    a as usize ^ b as usize
}
