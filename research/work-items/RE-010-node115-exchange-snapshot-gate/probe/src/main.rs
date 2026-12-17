//! RE-010 probe for #115 0x5a6db30: every 10,000 heights, publish a height and
//! digest on a counted channel and pass the result through.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc::{Sender, UnboundedSender};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Digest = (u64, [u8; 32]);

/// Byte tag at +0, compared with 1. The third value only selects that
/// comparison. The real type is unknown.
#[derive(Clone, Copy, PartialEq)]
#[repr(u8)]
pub enum Mode {
    Zero,
    One,
    Other,
}

/// Stand-in for the `Option<u64>` at +0x10e8. The third value only selects
/// the observed comparison with 1.
pub enum Freeze {
    Zero,
    At(u64),
    Other,
}

pub struct Context {
    unread: [u64; 5],
    height: u64,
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
    pub freeze_height: Freeze,
}

pub struct Exchange {
    pub locus: Box<Locus>,
}

/// 128 bytes. The first two fields are freed as byte buffers on rejection.
#[repr(C)]
pub struct Produced {
    first: Vec<u8>,
    second: Vec<u8>,
    unread: u64,
    height: u64,
    digest: [u8; 32],
    tail: [u64; 4],
}

/// The channel and its count of queued messages, at +0x28 and +0x30.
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
pub struct Publisher {
    pub mode: Mode,
    unread: [u64; 4],
    pub digests: CountedSender<Digest>,
}

impl Exchange {
    #[inline(never)]
    pub fn publish(&self, produced: Option<Produced>, publisher: &Publisher) -> Option<Produced> {
        let height = self.locus.context.height();
        if height % 10_000 != 0 {
            return None;
        }
        let found = produced.as_ref()?;
        let running = match self.locus.freeze_height {
            _ if publisher.mode == Mode::One => false,
            Freeze::At(freeze_height) => {
                assert!(freeze_height >= self.locus.context.height());
                freeze_height != height
            }
            _ => true,
        };
        if running {
            publisher.digests.send((found.height, found.digest));
        }
        produced
    }
}

/// A second user of Tokio's list push, which the target also keeps out of line.
#[inline(never)]
pub fn bounded(sender: &Sender<Digest>, message: Digest) -> bool {
    sender.try_send(message).is_err()
}

fn main() {
    black_box(bounded as fn(&Sender<Digest>, Digest) -> bool);
    black_box(Exchange::publish as fn(&Exchange, Option<Produced>, &Publisher) -> Option<Produced>);
}
