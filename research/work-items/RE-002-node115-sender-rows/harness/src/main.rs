//! Rows that own channel senders. Only the machine code of their destructors is compared; nothing is run.
#![allow(unexpected_cfgs, dead_code, unused_imports)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::ptr::drop_in_place as glue;
use std::sync::{Arc, atomic::AtomicU64};
use tokio::sync::mpsc::{Sender, UnboundedSender};
use up::{Item, Other, Reply};
mod filler;
use wire::Counted;

type Hash = [u64; 4];
/// The counted sender has its own module, so its destructor can fall into another unit than the rows.
mod wire {
    use super::*;
    /// A sender with a shared count of the queued messages and three plain words.
    pub struct Counted<T> {
        tx: UnboundedSender<T>,
        queued: Arc<AtomicU64>,
        limits: [u64; 3],
    }
    #[cfg(c0)]
    pub fn weight() {
        black_box(glue::<UnboundedSender<Item>> as *const ());
        filler::run::<100>();
    }
}
pub enum Small {
    Ring(VecDeque<Hash>),
    Tree(BTreeMap<Hash, ()>),
}
pub struct Seen {
    order: VecDeque<Hash>,
    set: Small,
    limits: [u64; 2],
}
pub struct Client {
    out: (Counted<Item>, Counted<Other>),
    seen: Seen,
    since: u64,
}
/// The largest niche is at offset 0 of the key, so rustc keeps the key before the sender.
#[repr(C)]
pub struct RowKey {
    active: bool,
    id: u64,
    height: u64,
}
pub struct Row {
    key: RowKey,
    tx: Sender<Reply>,
    extra: u64,
}
fn main() {
    black_box(up::first as fn(_, _, _));
    black_box(up::second as fn(_, _));
    black_box(up::third as fn(_, _));
    black_box(glue::<Client> as *const ());
    black_box(glue::<BTreeMap<u64, Client>> as *const ());
    black_box(glue::<std::vec::IntoIter<Row>> as *const ());
    #[cfg(a0)]
    black_box(glue::<Row> as *const ());
    #[cfg(a1)]
    black_box(glue::<Counted<Other>> as *const ());
    #[cfg(a2)]
    black_box(glue::<Seen> as *const ());
    #[cfg(a3)]
    black_box(glue::<Counted<Item>> as *const ());
    #[cfg(a4)]
    black_box(glue::<Vec<Row>> as *const ());
    #[cfg(a5)]
    black_box(glue::<BTreeMap<Hash, ()>> as *const ());
    #[cfg(a6)]
    black_box(glue::<VecDeque<Hash>> as *const ());
    #[cfg(a7)]
    black_box(BTreeMap::<u64, Client>::remove::<u64> as fn(_, _) -> _);
    #[cfg(a8)]
    black_box(glue::<Small> as *const ());
    #[cfg(a9)]
    black_box(glue::<UnboundedSender<Item>> as *const ());
    #[cfg(b0)]
    black_box(glue::<UnboundedSender<Other>> as *const ());
    #[cfg(b1)]
    black_box(glue::<Sender<Reply>> as *const ());
    #[cfg(b2)]
    black_box(UnboundedSender::<Item>::send as fn(_, _) -> _);
    #[cfg(b3)]
    black_box(UnboundedSender::<Other>::send as fn(_, _) -> _);
    #[cfg(b4)]
    black_box(Sender::<Reply>::try_send as fn(_, _) -> _);
    #[cfg(b5)]
    black_box(glue::<Vec<Client>> as *const ());
    #[cfg(b6)]
    black_box(glue::<Option<Client>> as *const ());
    #[cfg(b7)]
    black_box(tokio::sync::mpsc::unbounded_channel::<Item> as fn() -> _);
    #[cfg(b8)]
    black_box(tokio::sync::mpsc::unbounded_channel::<Other> as fn() -> _);
    #[cfg(b9)]
    black_box(tokio::sync::mpsc::channel::<Reply> as fn(_) -> _);
    #[cfg(c0)]
    wire::weight();
    #[cfg(c1)]
    black_box(glue::<(u64, Client)> as *const ());
    #[cfg(f0)]
    filler::a::run::<0>();
    #[cfg(f1)]
    filler::b::run::<0>();
    #[cfg(f2)]
    filler::c::run::<0>();
    #[cfg(f3)]
    filler::d::run::<0>();
}
