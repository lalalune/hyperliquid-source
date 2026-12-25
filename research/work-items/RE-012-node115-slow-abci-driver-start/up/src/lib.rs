//! Start of the "node slow abci_state driver" thread of node #115 (0x5a6cbc0): an unbounded tokio channel of 88-byte messages with a
//! shared counter, and the driver closure that takes its receiving end. The channel is tokio 1.53.1 and the handles are std
//! Arcs; sizes, capture order, drop order, strings and constants are observed, the type and field names are ours. MIT.
#![allow(dead_code)]
use std::hint::black_box;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

// Three shared states with different contents, so that each has its own `Arc::drop_slow`.
pub struct StateA([u64; 4], Vec<Vec<u8>>);
pub struct StateB(Vec<Vec<u8>>, [u64; 5]);
pub struct StateC([u64; 6], Vec<Vec<u8>>);
/// 40-byte element with an Arc at +0x20.
pub struct Row([u64; 4], Arc<[u64; 2]>);
/// 88 bytes: 32 of them and a 32-byte header fill one 0xb20-byte channel block.
pub struct Message(Vec<Row>, [u64; 8]);

/// 120 bytes; its drop (0x5a4bab0) is only called here. The first byte is 0 when there is something to drop.
#[repr(u8)]
pub enum Request {
    Live(Live),
    Dead,
}
pub struct Live(
    [u64; 2],
    Arc<StateB>,
    Arc<StateC>,
    UnboundedSender<Message>,
    Arc<AtomicUsize>,
    [u64; 3],
    UnboundedReceiver<Message>,
    Arc<AtomicUsize>,
    [u64; 3],
);

pub struct Sender {
    tx: UnboundedSender<Message>,
    queued: Arc<AtomicUsize>,
    name: &'static str,
    limit: usize,
}
pub struct Receiver {
    rx: UnboundedReceiver<Message>,
    queued: Arc<AtomicUsize>,
    name: &'static str,
}
#[inline(always)]
fn channel(name: &'static str, limit: usize) -> (Sender, Receiver) {
    let (tx, rx) = unbounded_channel();
    let queued = Arc::new(AtomicUsize::new(0));
    (Sender { tx, queued: queued.clone(), name, limit }, Receiver { rx, queued, name })
}

extern "Rust" {
    // 0x15d63c0: supervised thread launch.
    fn ext_spawn(name: &'static str, task: Box<dyn FnOnce() + Send>);
}
extern "C-unwind" {
    // 0x5649df0: reads a flag of the first state.
    fn ext_flag(state: *const u8) -> bool;
    // Stand-in for the driver body, 0x5a34440, which is not modelled.
    fn ext_run(a: *mut u8, request: *mut u8, rx: *mut u8, c: *mut u8, b: *mut u8, flag: bool);
}
#[inline(always)]
fn spawn<F: FnOnce() + Send + 'static>(name: &'static str, f: F) {
    unsafe { ext_spawn(name, Box::new(f)) }
}

#[inline(never)]
pub fn start(a: Arc<StateA>, b: Arc<StateB>, request: Request, c: Arc<StateC>) -> Sender {
    let flag = unsafe { ext_flag(&*a as *const StateA as *const u8) };
    let (tx, rx) = channel("slow abci block", 5000);
    spawn("node slow abci_state driver", move || {
        let (mut a, mut request, mut rx, mut c, flag, mut b) = (a, request, rx, c, flag, b);
        unsafe {
            ext_run(
                &mut a as *mut _ as _,
                &mut request as *mut _ as _,
                &mut rx as *mut _ as _,
                &mut c as *mut _ as _,
                &mut b as *mut _ as _,
                flag,
            )
        }
    });
    tx
}

// Other owners of the same types, as in the node: they keep the drop glue and `drop_slow` out of line.
macro_rules! users { ($($f:ident $t:ty;)*) => {$(
    #[inline(never)] pub unsafe fn $f(p: *mut $t, q: *mut $t) { std::ptr::drop_in_place(p); black_box(q); std::ptr::drop_in_place(q) }
)*} }
users! {
    two_senders Sender; two_receivers Receiver; two_tx UnboundedSender<Message>; two_rx UnboundedReceiver<Message>;
    two_a Arc<StateA>; two_b Arc<StateB>; two_c Arc<StateC>;
}

// Padding modules. The compiler merges its smallest codegen units first; these big ones make it keep `list::channel` of tokio in
// another unit than `start`, as the order of the first stores in 0x5a6cbc0 shows.
macro_rules! step { ($x:ident $k:expr) => { $x[$k % 64] = ($x[($k * 7) % 64] ^ $k).wrapping_mul($x[($k * 5 + 3) % 64] | 1); } }
macro_rules! steps { ($x:ident $($k:literal)*) => {$( step!($x $k); step!($x $k + 8); step!($x $k + 16); step!($x $k + 24); )*} }
macro_rules! padding { ($($m:ident $($n:literal)*;)*) => {$(
    mod $m { #[inline(never)] pub fn f(x: &mut [u64; 64]) { $( steps!(x 0 1 2 3 4 5 6 7); x[$n] ^= $n; )* } }
)*
    fn keep_padding() { $( black_box($m::f as *const ()); )* }
} }
padding! { pad0 1 2 3 4 5; pad1 1 2 3 4 5 6; pad2 1 2 3 4 5 6 7; pad3 1 2 3 4 5 6 7 8 9; pad4 1 2 3 4 5 6 7 8 9 10; pad5 1 2 3 4 5 6 7 8 9 10 11; }

pub fn keep() {
    keep_padding();
    black_box(start as *const ());
    black_box((two_senders as *const (), two_receivers as *const (), two_tx as *const (), two_rx as *const ()));
    black_box((two_a as *const (), two_b as *const (), two_c as *const ()));
}
