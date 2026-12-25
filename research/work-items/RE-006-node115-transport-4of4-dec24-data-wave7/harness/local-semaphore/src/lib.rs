//! local_semaphore() of src/net-utils (window.rs, copied by verify.py) with its address taken, so that the limit stays
//! a reference. The second root is one more caller of the ring insertion, which #115 also keeps as a function of its own
//! (0x476ad70).
use std::{collections::VecDeque, hint::black_box, net::IpAddr, sync::Arc};
use tokio::sync::Semaphore;

include!("window.rs");

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Row = (IpAddr, Arc<Semaphore>);

#[inline(never)]
pub fn ring_insertion(ring: &mut VecDeque<Row>, at: usize, row: Row) {
    ring.insert(at, row);
}

#[inline(never)]
pub fn roots() {
    black_box(local_semaphore as *const ());
    black_box(ring_insertion as *const ());
}
