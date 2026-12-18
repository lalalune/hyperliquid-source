// SPDX-License-Identifier: MIT
// Independent register-boundary model of node #115 0x24c9000..0x24c91fd.
#![allow(unsafe_op_in_unsafe_fn)]
#[repr(C)]
pub struct Deque { pub capacity: usize, pub data: *const u8, pub head: usize, pub len: usize }
#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct Search { pub missing: usize, pub index: usize }
unsafe extern "C" { fn memcmp(a: *const u8, b: *const u8, len: usize) -> i32; }
#[inline(always)]
unsafe fn segment(data: *const u8, mut size: usize, key: *const u8) -> Search {
    if size == 0 { return Search { missing: 1, index: 0 }; }
    let mut base = 0;
    while size > 1 {
        let half = size / 2;
        let mid = base + half;
        if memcmp(data.add(mid * 48), key, 20) <= 0 { base = mid; }
        size -= half;
    }
    let ordering = memcmp(data.add(base * 48), key, 20);
    Search { missing: usize::from(ordering != 0), index: base + usize::from(ordering < 0) }
}
/// Requires readable descriptor and sorted 20-byte keys in 48-byte rows.
/// Nonempty: capacity>0, len<=capacity, head<2*capacity; backing allocation
/// covers capacity rows. No target machine code is included or executed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn deque_search(map: *const Deque, key: *const u8) -> Search {
    let map = &*map;
    if map.len == 0 { return Search { missing: 1, index: 0 }; }
    let head = map.head - if map.head >= map.capacity { map.capacity } else { 0 };
    let first = map.capacity - head;
    if map.len <= first { return segment(map.data.add(head * 48), map.len, key); }
    let pivot = memcmp(map.data, key, 20);
    if pivot == 0 { return Search { missing: 0, index: first }; }
    if pivot > 0 { return segment(map.data.add(head * 48), first, key); }
    let mut found = segment(map.data, map.len - first, key);
    found.index += first;
    found
}
