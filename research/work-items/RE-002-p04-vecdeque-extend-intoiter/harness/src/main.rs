//! RE-002 (11389), MIT: VecDeque<T>::extend(Vec<T>) for a 192-byte element holding an Option<Bytes>.
use std::collections::VecDeque;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

/// Layout stand-in: repr(C) keeps the Bytes at +0x28 as in the drop 0x2823630 of node 115.
#[repr(C)]
pub struct Item {
    pub a: [u64; 5],
    pub body: Option<bytes::Bytes>,
    pub b: [u64; 15],
}

#[inline(never)]
pub fn push_all(q: &mut VecDeque<Item>, v: Vec<Item>) {
    q.extend(v);
}

fn main() {
    let n = std::env::args().count() as u64;
    let mut q = std::hint::black_box(VecDeque::new());
    let v: Vec<Item> = (0..n).map(|i| Item { a: [i; 5], body: if i > 2 { Some(bytes::Bytes::from(vec![i as u8])) } else { None }, b: [i; 15] }).collect();
    push_all(&mut q, std::hint::black_box(v));
    std::hint::black_box(&q);
}
