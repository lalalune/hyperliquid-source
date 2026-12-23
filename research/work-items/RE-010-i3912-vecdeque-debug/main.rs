//! VecDeque Debug probe for hl-node #115 (std only).
//! `<VecDeque<Oid> as Debug>::fmt` and `<VecDeque<PriorityDequeEntry> as Debug>::fmt`.
//! Only the element size (8 and 32 bytes) and the element `&T: Debug` vtable reach
//! the compiled body; field types of PriorityDequeEntry are layout stand-ins.

#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::VecDeque;
use std::fmt::{self, Debug, Formatter};
use std::hint::black_box;

#[derive(Debug)]
struct Oid(u64);

struct Opaque8(u64);
impl Debug for Opaque8 {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", black_box(self.0))
    }
}
struct Opaque24([u64; 3]);
impl Debug for Opaque24 {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", black_box(self.0[0]))
    }
}

#[derive(Debug)]
struct PriorityDequeEntry {
    time: Opaque8,
    key: Opaque24,
}

fn main() {
    let mut a: VecDeque<Oid> = VecDeque::new();
    a.push_back(Oid(black_box(1)));
    a.push_front(Oid(black_box(2)));
    let mut b: VecDeque<PriorityDequeEntry> = VecDeque::new();
    b.push_back(PriorityDequeEntry { time: Opaque8(black_box(3)), key: Opaque24([4, 5, 6]) });
    b.push_front(PriorityDequeEntry { time: Opaque8(black_box(7)), key: Opaque24([8, 9, 10]) });
    let da: &dyn Debug = black_box(&a);
    let db: &dyn Debug = black_box(&b);
    println!("{:?} {:?}", da, db);
}
