//! Wave-20 unattributed-a drop-glue probe (independently authored, MIT).
//! Layout hypotheses inferred statically from node #115 drop glue at 0x1881ca0
//! (niche-encoded enum: VecDeque of 32-byte String-led elements | BTreeMap<String, V>)
//! and the BTreeMap IntoIter::dying_next leaf/internal node sizes it calls.
#![forbid(unsafe_code)]
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub enum Store<V> {
    Queue(VecDeque<(String, u64)>),
    Map(BTreeMap<String, V>),
}

#[inline(never)]
fn mk<V: Clone>(v: V, q: bool) -> Store<V> {
    if q {
        let mut d = VecDeque::new();
        d.push_back((String::from("a"), 1u64));
        Store::Queue(d)
    } else {
        let mut m = BTreeMap::new();
        m.insert(String::from("a"), v);
        Store::Map(m)
    }
}

#[inline(never)]
fn ex<V: Clone>(v: V) {
    let a = black_box(mk(v.clone(), true));
    let b = black_box(mk(v, false));
    drop(black_box(a));
    drop(black_box(b));
}

fn main() {
    let q = black_box(true);
    ex(q);
    ex(1u8);
    ex(1u32);
    ex(1i32);
    ex(1.5f32);
    ex(1u64);
    ex(1i64);
    ex(1.5f64);
    ex([1u8; 20]);
    ex((1u32, 1u64));
}
