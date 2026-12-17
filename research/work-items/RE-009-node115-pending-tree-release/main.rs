//! RE-009, node #115. Exercise optional in-memory trees of the four
//! observed strides. The array split is a layout witness only.
use std::{collections::BTreeMap, hint::black_box};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Pending<const N: usize> = BTreeMap<[u32; N], [u32; 4]>;

#[inline(never)]
fn release<const N: usize>(pending: Option<Pending<N>>) {
    drop(pending)
}

#[inline(never)]
fn exercise<const N: usize>() {
    assert_eq!(size_of::<Option<Pending<N>>>(), 32);
    release::<N>(black_box(None));
    for count in [0, 1, 11, 12, 1024] {
        let mut tree = Pending::new();
        for i in 0..count {
            assert!(tree.insert([i; N], [i; 4]).is_none());
        }
        assert_eq!(tree.len(), count as usize);
        if count > 0 {
            assert_eq!(tree.insert([0; N], [count; 4]), Some([0; 4]));
        }
        release(black_box(Some(tree)));
    }
    // Retain both the bare and optional form for comparison.
    black_box(drop::<Pending<N>> as fn(_))(Pending::new());
    println!(
        "released stride {} absent and 0/1/11/12/1024 entries",
        4 * N + 16
    );
}

fn main() {
    exercise::<4>();
    exercise::<5>();
    exercise::<8>();
    exercise::<14>();
}
