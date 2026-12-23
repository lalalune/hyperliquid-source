//! In_msg forwarder closure probe for codegen-unit placement (static inspection only, never executed).
#[allow(dead_code)]
#[path = "../../RE-012-i3911-b-blocking-recv/net_utils/lib.rs"]
mod net_utils;
use net_utils::channel::{Receiver, Sender};
use std::{hint::black_box, sync::Arc};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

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

pub struct Replay { pub tx: Sender<Delivery>, pub extra: u64 }
pub struct Outputs { pub first: Sender<Message>, pub n: [u64; 3], pub replay: Replay, pub tail: u64 }

#[inline(never)]
fn spawner(name: &'static str, f: Box<dyn FnOnce() + Send>) { black_box((name, Box::into_raw(f))); }

#[inline(never)]
fn spawn_route(mut rx: Receiver<Message>, a: u64, b: u64, outs: Outputs, out: Sender<Message>, z: [u64; 3]) {
    spawner("in_msg forwarder", Box::new(move || {
        let _keep = (a, b, z);
        while let Some(item) = rx.blocking_recv() {
            if let Message::Nested(inner) = &item {
                if let Inner::Shared(owner) = &**inner {
                    outs.replay.tx.send(Delivery::Transaction(owner.clone()));
                }
            }
            out.send(item);
        }
    }))
}

#[inline(never)]
fn other_a(tx: &tokio::sync::mpsc::UnboundedSender<Message>, m: Message) -> bool { tx.send(m).is_ok() }
#[inline(never)]
fn other_b(tx: &tokio::sync::mpsc::UnboundedSender<Delivery>, m: Delivery) -> bool { tx.send(m).is_ok() }
#[inline(never)]
fn other_c(rx: &mut tokio::sync::mpsc::UnboundedReceiver<Message>) -> Option<Message> { rx.try_recv().ok() }
#[inline(never)]
fn other_d(tx: &tokio::sync::mpsc::UnboundedSender<Message>, m: Message, n: Message) -> bool { tx.send(m).is_ok() & tx.send(n).is_ok() }
#[inline(never)]
fn other_e(tx: &tokio::sync::mpsc::UnboundedSender<Delivery>, m: Delivery, n: Delivery) -> bool { tx.send(m).is_ok() & tx.send(n).is_ok() }

fn main() {
    black_box(spawn_route as *const ());
    black_box(other_a as *const ());
    black_box(other_b as *const ());
    black_box(other_c as *const ());
    black_box(other_d as *const ());
    black_box(other_e as *const ());
}
