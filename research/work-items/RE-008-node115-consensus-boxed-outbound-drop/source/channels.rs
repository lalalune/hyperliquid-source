//! Downstream crate: the tasks that own the channel ends of node #115 consensus.
use messages::*;
use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
use tokio::sync::mpsc;

/// Sized jemalloc entry points under their prefixed names. Alignments of at most
/// sixteen bytes that do not exceed the size need no flags.
struct SizedAlloc;

extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

#[inline(always)]
fn align_flags(layout: &Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for SizedAlloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match align_flags(&layout) {
            0 => _rjem_malloc(layout.size()),
            flags => _rjem_mallocx(layout.size(), flags),
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        _rjem_sdallocx(ptr, layout.size(), align_flags(&layout))
    }
}

#[global_allocator]
static ALLOC: SizedAlloc = SizedAlloc;

type Receiver<T> = Counted<mpsc::UnboundedReceiver<T>>;
type Sender<T> = Counted<mpsc::UnboundedSender<T>>;

/// Both ends, held by one task.
pub struct Ends<T> {
    rx: Receiver<T>,
    tx: Sender<T>,
    name: String,
}

/// Other users of the same types. They keep the drop glue out of line, as the
/// node's own tasks do. They are not recovered code.
#[inline(never)]
fn close<T>(rx: Receiver<T>, tx: Sender<T>, ends: &mut Vec<Ends<T>>, txs: &mut Vec<Sender<T>>, rxs: &mut Vec<Receiver<T>>) {
    rxs.clear();
    txs.clear();
    ends.clear();
    drop(rx);
    drop(tx);
}
#[inline(never)]
fn send_and_close<T>(value: T, tx: Sender<T>, rx: Receiver<T>, ends: &mut Vec<Ends<T>>, txs: &mut Vec<Sender<T>>, rxs: &mut Vec<Receiver<T>>) {
    let _ = tx.end.send(value);
    rxs.clear();
    txs.clear();
    ends.clear();
    drop(rx);
    drop(tx);
}

#[inline(never)]
fn close_plain<T>(rx: mpsc::UnboundedReceiver<T>, tx: mpsc::UnboundedSender<T>) {
    drop(rx);
    drop(tx);
}

#[no_mangle]
pub fn use_channels() {
    users();
    map_users();
    channel_users();
    black_box(one::<Links> as fn(_, _, _));
    black_box(list::<Links> as fn(_, _, _, _));
    black_box(send_and_close::<Bytes> as fn(_, _, _, _, _, _));
    black_box(send_and_close::<String> as fn(_, _, _, _, _, _));
    black_box(send_and_close::<Frame> as fn(_, _, _, _, _, _));
    black_box(send_and_close::<Message> as fn(_, _, _, _, _, _));
    black_box(send_and_close::<Task> as fn(_, _, _, _, _, _));
    black_box(send_and_close::<Stored> as fn(_, _, _, _, _, _));
    black_box(close::<Words> as fn(_, _, _, _, _));
    black_box(close::<u64> as fn(_, _, _, _, _));
    black_box(close::<Numbered<Bytes>> as fn(_, _, _, _, _));
    black_box(close::<Numbered<Frame>> as fn(_, _, _, _, _));
    black_box(close_plain::<Bytes> as fn(_, _));
    black_box(close_plain::<String> as fn(_, _));
    black_box(close_plain::<Frame> as fn(_, _));
    black_box(close_plain::<Message> as fn(_, _));
    black_box(close_plain::<Task> as fn(_, _));
    black_box(close_plain::<Stored> as fn(_, _));
    black_box(close_plain::<Words> as fn(_, _));
    black_box(close_plain::<u64> as fn(_, _));
    black_box(close_plain::<Numbered<Bytes>> as fn(_, _));
    black_box(close_plain::<Numbered<Frame>> as fn(_, _));
}

#[inline(never)]
fn one<T>(a: T, b: T, c: &mut Option<T>) {
    drop(a);
    *c = None;
    drop(b)
}
#[inline(never)]
fn list<T>(a: Vec<T>, b: Vec<T>, c: &mut Vec<T>, d: &mut Option<Vec<T>>) {
    *d = None;
    c.clear();
    drop(a);
    drop(b)
}
