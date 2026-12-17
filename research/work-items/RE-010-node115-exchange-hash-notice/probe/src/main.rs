//! Send the current height and its stored hash (#115 0x5a6c8f0..0x5a6cbbb).
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc::{Sender, UnboundedSender};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Digest = (u64, [u8; 32]);

/// 64-bit tag at +0 with at least three values. Two stops the notice.
#[derive(Clone, Copy, PartialEq)]
#[repr(u64)]
pub enum Mode {
    Zero,
    One,
    Two,
}

pub struct Context {
    unread: [u64; 5],
    height: u64, // +0x28
}

impl Context {
    pub fn height(&self) -> u64 {
        self.height
    }
}

#[repr(C)]
pub struct Locus {
    pub context: Context,
    unread: [u64; 535],
    pub freeze_height: Option<u64>, // +0x10e8
    gap: [u64; 1306],
    pub interval: NonZeroU64, // +0x39c8
}

/// Sorted map kept as a tree or as a ring.
pub enum Map<K, V> {
    Tree(BTreeMap<K, V>),
    Ring(VecDeque<(K, V)>),
}

impl<K: Ord, V> Map<K, V> {
    fn last(&self) -> Option<(&K, &V)> {
        match self {
            Map::Tree(tree) => tree.last_key_value(),
            Map::Ring(ring) => ring.back().map(|(key, value)| (key, value)),
        }
    }
}

/// The channel and its count of queued messages.
pub struct CountedSender<T> {
    sender: UnboundedSender<T>,
    queued: Arc<AtomicUsize>,
}

impl<T> CountedSender<T> {
    pub fn send(&self, message: T) {
        self.queued.fetch_add(1, Ordering::SeqCst);
        if self.sender.send(message).is_err() {
            self.queued.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

#[repr(C)]
pub struct Exchange {
    pub mode: Mode,
    unread: [u64; 127],
    pub hashes: Map<u64, [u8; 32]>, // +0x400
    gap: [u64; 6],
    pub locus: Box<Locus>, // +0x450
}

impl Exchange {
    fn frozen(&self, height: u64) -> bool {
        match self.locus.freeze_height {
            Some(freeze_height) => {
                assert!(freeze_height >= self.locus.context.height());
                freeze_height == height
            }
            None => false,
        }
    }

    #[inline(never)]
    pub fn notify_hash(&self, digests: &CountedSender<Digest>) {
        let height = self.locus.context.height();
        if self.frozen(height) || height % self.locus.interval != 0 || self.mode == Mode::Two {
            return;
        }
        let Some((&at, &hash)) = self.hashes.last() else { return };
        if at == height {
            digests.send((height, hash));
        }
    }
}

/// A second user of Tokio's list push, which the target also keeps out of line.
#[inline(never)]
pub fn bounded(sender: &Sender<Digest>, message: Digest) -> bool {
    sender.try_send(message).is_err()
}

fn main() {
    black_box(bounded as fn(&Sender<Digest>, Digest) -> bool);
    black_box(Exchange::notify_hash as fn(&Exchange, &CountedSender<Digest>));
}
