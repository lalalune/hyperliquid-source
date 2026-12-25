//! Preserve one concrete metered receiver for inspection, never invoke it.
// The receiver is compiled from the historical channel source pinned by
// RE-012-i3911-channel-send-history (sha256 553ed5bd..), copied unchanged.
// The live src/net-utils/src/channel.rs moved this call site after 7444817c86.
// The module keeps the net_utils::channel path of the shared crate.
#[allow(dead_code)]
#[path = "../net_utils/lib.rs"]
mod net_utils;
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
