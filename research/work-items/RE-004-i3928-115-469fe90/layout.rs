// SPDX-License-Identifier: MIT
//! Offset witness only. Unobserved storage stays opaque.
use core::mem::{offset_of, size_of};

type Key = [u8; 20];
#[repr(C)]
struct Value {
    tag: u8,
    peer: Key,
}
#[repr(C)]
struct Row {
    key: Key,
    value: Value,
}
#[repr(C)]
struct Branch {
    prefix: [u8; 8],
    keys: [Key; 11],
    gap: [u8; 2],
    count: u16,
    values: [Value; 11],
    edges: [usize; 12],
}

const fn compact(head: usize, index: usize, capacity: usize) -> usize {
    let sum = head + index;
    let slot = if sum >= capacity { sum - capacity } else { sum };
    slot * size_of::<Row>() + offset_of!(Row, value)
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".layout")]
pub static OFFSETS: [usize; 11] = [
    offset_of!(Branch, keys), size_of::<Key>(), offset_of!(Branch, count),
    offset_of!(Branch, values), size_of::<Value>(), offset_of!(Branch, edges),
    size_of::<usize>(), size_of::<Row>(), compact(6, 0, 7), compact(6, 1, 7),
    compact(6, 6, 7),
];
