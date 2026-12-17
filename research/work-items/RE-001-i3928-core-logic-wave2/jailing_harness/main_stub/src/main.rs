#![forbid(unsafe_code)]

use base_stub::{JailingInfo, L1Map, Time};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

fn main() {
    let m_t = black_box(L1Map::<[u8; 20], Time>::Small(VecDeque::new()));
    l1_stub::drop_box_into_iter(Box::new(m_t.into_iter()));
    let m_u = black_box(L1Map::<(), JailingInfo>::Small(VecDeque::new()));
    let mut bm = black_box(BTreeMap::<(), JailingInfo>::new());
    let _ = black_box(l1_stub::probe_btree_unit(&mut bm));
    l1_stub::drop_l1map_unit_jailing(m_u);
    let d32 = black_box(VecDeque::<([u8; 32], u64)>::new());
    let k32 = black_box([0u8; 32]);
    let _ = black_box(l1_stub::vd_bsearch_32_by(&d32, &k32));
}
