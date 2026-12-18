//! Build vehicle for the negative 0x5a5ba50 drop-body probe; never executed during analysis.
#![forbid(unsafe_code)]
use links_up::{chan_f, chan_n, kc, kf, kn, Counted, Links};
use sender_arc_up::{chan, ktx, ky, M, Y};
use std::hint::black_box;
#[cfg(not(feature = "plain_sender"))]
use std::mem::ManuallyDrop;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use tokio::sync::mpsc;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// An 8-byte direct-drop placeholder. ManuallyDrop isolates the outer call boundary.
#[cfg(not(feature = "plain_sender"))]
pub struct First(pub ManuallyDrop<mpsc::UnboundedSender<M>>);

#[cfg(not(feature = "plain_sender"))]
impl Drop for First {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
        #[cfg(not(feature = "no_unwind"))]
        if black_box(false) {
            panic!("opaque first-drop unwind edge");
        }
    }
}

/// The pair shape established separately at node #115 VA 0x5a56e20.
#[repr(C)]
pub struct Pair {
    pub tx: mpsc::UnboundedSender<M>,
    pub y: Arc<Y>,
}

#[cfg(not(feature = "plain_sender"))]
type FirstField = First;
#[cfg(feature = "plain_sender")]
type FirstField = mpsc::UnboundedSender<M>;

/// Composite field order inferred solely from target drop displacements.
#[repr(C)]
pub struct Outer {
    pub first: FirstField,
    pub shared: Arc<Y>,
    pub before_links: [u64; 2],
    pub links: Links,
    pub before_pair: [u64; 3],
    pub pair: Pair,
}

const _: [(); 128] = [(); std::mem::size_of::<Outer>()];

#[inline(never)]
pub fn eat(value: Outer) -> usize {
    let address = black_box(&value) as *const Outer as usize;
    if black_box(address) == 7 {
        panic!("opaque");
    }
    address
}

fn main() {
    let (first, _first_rx) = chan();
    let (pair_tx, _pair_rx) = chan();
    let (plain, _plain_rx) = chan_f();
    let (numbered, _numbered_rx) = chan_n();
    let counter = Arc::new(AtomicU64::new(0));
    let shared = Arc::new(Y { v: AtomicU64::new(0) });
    let pair_y = Arc::new(Y { v: AtomicU64::new(0) });
    // Keep Arc and channel child drop glue owned by the upstream crates.
    black_box(kn(numbered.clone()));
    black_box(kf(plain.clone()));
    black_box(kc(counter.clone()));
    black_box(ktx(first.clone()));
    black_box(ktx(pair_tx.clone()));
    black_box(ky(shared.clone()));
    black_box(ky(pair_y.clone()));
    let links = Links {
        numbered: Counted { end: numbered, counter: counter.clone() },
        fixed: [0; 3],
        plain: Counted { end: plain, counter },
    };
    let value = Outer {
        #[cfg(not(feature = "plain_sender"))]
        first: First(ManuallyDrop::new(first)),
        #[cfg(feature = "plain_sender")]
        first,
        shared,
        before_links: [0; 2],
        links,
        before_pair: [0; 3],
        pair: Pair { tx: pair_tx, y: pair_y },
    };
    black_box(std::mem::size_of_val(&value));
    black_box(eat(value));
}
