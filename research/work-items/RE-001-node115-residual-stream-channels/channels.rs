//! Constructor and live drop roots only. Concrete payloads are layout probes.
use std::hint::black_box;
use std::num::NonZeroU32;
use std::sync::{Arc, atomic::AtomicUsize};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Count = Arc<AtomicUsize>;
type Label = &'static str;
struct Tx<T>(UnboundedSender<T>, Count, Label, usize);
struct Rx<T>(UnboundedReceiver<T>, Count, Label);

#[inline(never)]
fn pair<T>(name: Label, limit: usize) -> (Tx<T>, Rx<T>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let count = Arc::new(AtomicUsize::new(0));
    (Tx(tx, count.clone(), name, limit), Rx(rx, count, name))
}

#[inline(never)]
fn release<T>(
    tx: UnboundedSender<T>,
    rx: UnboundedReceiver<T>,
    inputs: &mut Vec<UnboundedReceiver<T>>,
    outputs: &mut Vec<UnboundedSender<T>>,
) {
    inputs.clear();
    outputs.clear();
    drop(rx);
    drop(tx);
}

type One = Arc<Vec<u8>>;
type Two = (One, One);

#[repr(C)]
struct Timed<T>(NonZeroU32, u32, u32, T);

#[cfg(not(server))]
fn main() {
    macro_rules! channel {
        ($t:ty, $size:literal) => {{
            const _: () = assert!(size_of::<$t>() == $size && align_of::<$t>() == 8);
            black_box(pair::<$t> as fn(_, _) -> _);
            black_box(release::<$t> as fn(_, _, _, _));
        }};
    }
    channel!(One, 8);
    channel!(Timed<One>, 24);
    channel!(Timed<Two>, 32);
    channel!(Two, 16);
}

#[cfg(server)]
#[inline(never)]
fn fixed<T>(name: Label) -> (Tx<T>, Rx<T>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let count = Arc::new(AtomicUsize::new(0));
    (Tx(tx, count.clone(), name, 5000), Rx(rx, count, name))
}

#[cfg(server)]
fn main() {
    use messages::{Message, PeerView, Task, Words};
    messages::channel_users();
    macro_rules! channel {
        ($t:ty, $size:literal) => {{
            const _: () = assert!(size_of::<$t>() == $size && align_of::<$t>() == 8);
            black_box(fixed::<$t> as fn(_) -> _);
            black_box(release::<$t> as fn(_, _, _, _));
        }};
    }
    channel!(String, 24);
    channel!(u64, 8);
    channel!(PeerView, 176);
    channel!(Task, 64);
    channel!(Words, 40);
    channel!(Message, 376);
    channel!((u64, [u64; 4]), 40);
}
