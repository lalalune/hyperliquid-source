//! Preserve one concrete metered receiver for inspection, never invoke it.
use net_utils::channel::Receiver;
use std::{hint::black_box, sync::Arc};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// The queue carries either a shared owner alone or a unique and a shared
// owner. Pointee types are opaque to receive. Only the envelope is modeled.
#[allow(dead_code)]
enum Delivery {
    Transaction(Arc<u8>),
    Block(Box<u64>, Arc<u8>),
}

const _: () = {
    assert!(size_of::<Delivery>() == 16);
    assert!(size_of::<Option<Delivery>>() == 24);
};

fn main() {
    black_box(Receiver::<Delivery>::blocking_recv as *const ());
}
