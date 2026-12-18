//! Link a single forwarding loop for static inspection only.
use net_utils::channel::{Receiver, Sender};
use std::{hint::black_box, sync::Arc};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Opaque alternatives keep both tests live. The actual message schema is open.
#[allow(dead_code)]
enum Inner {
    Shared(Arc<Vec<u8>>),
    Other(Vec<u8>),
}

#[allow(dead_code)]
enum Message {
    Nested(Box<Inner>),
    Direct(Arc<Vec<u8>>),
    Opaque(Vec<u8>, [u64; 5]),
    Other,
}

#[allow(dead_code)]
enum Delivery {
    Transaction(Arc<Vec<u8>>),
    Block(Box<u64>, Arc<Vec<u8>>),
}

const _: () = {
    assert!(size_of::<Message>() == 64);
    assert!(size_of::<Delivery>() == 16);
};

#[inline(never)]
fn route(rx: Receiver<Message>, replay: Sender<Delivery>, out: Sender<Message>) {
    rx.blocking_forward(replay, out, |item| match item {
        Message::Nested(inner) => match &**inner {
            Inner::Shared(owner) => Some(Delivery::Transaction(owner.clone())),
            Inner::Other(_) => None,
        },
        _ => None,
    })
}

fn main() {
    black_box(route as *const ());
}
