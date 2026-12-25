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
    hv_users();
    black_box(rows as fn(_));
    black_box(rows2 as fn(_) -> _);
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

pub mod hvm {
    use std::hint::black_box;
    pub enum Hs { M(std::collections::BTreeSet<[u8; 32]>), L(Vec<[u8; 32]>, u64) }
    pub struct HvIn { pub a: Vec<[u8; 32]>, pub k: u64, pub b: std::cell::UnsafeCell<Hs> }
    pub struct Hv(pub std::mem::ManuallyDrop<HvIn>);
    impl Drop for Hv { fn drop(&mut self) { unsafe { std::mem::ManuallyDrop::drop(&mut self.0) } } }
    #[inline(never)] pub fn mkhv(n: u8, m: bool) -> Hv { let a = vec![[n; 32]]; if m { let s: std::collections::BTreeSet<[u8; 32]> = [[n; 32]].into_iter().collect(); Hv(std::mem::ManuallyDrop::new(HvIn { a, k: n as u64, b: Hs::M(s).into() })) } else { let v = vec![[n; 32]]; Hv(std::mem::ManuallyDrop::new(HvIn { a, k: 1, b: Hs::L(v, n as u64).into() })) } }
    #[inline(never)] pub fn dropset(s: std::collections::BTreeSet<[u8; 32]>) -> usize { let mut n = 0; for k in s { n += k[0] as usize; } n }
    #[inline(never)] pub fn eathv(t: Hv) -> usize { let r = black_box(&t) as *const Hv as usize; if black_box(r) == 7 { panic!("t") } r }
}
#[repr(u64)]
#[derive(Clone, Copy)]
pub enum Tag { A }
pub struct Value {
    pub p: (std::num::NonZeroU64, u64),
    pub o: Outputs,
    pub h: hvm::Hv,
    pub w: [u64; 4],
}
pub type PeerRow = (u64, Value);
#[inline(never)]
pub fn hv_users() {
    let nh = black_box(2u8); black_box(hvm::eathv(hvm::mkhv(nh, true))); black_box(hvm::eathv(hvm::mkhv(nh, false))); black_box(hvm::dropset([[nh; 32]].into_iter().collect()));
}
#[inline(never)]
fn rows(v: Vec<PeerRow>) { drop(black_box(v)); }
#[inline(never)]
fn rows2(v: Vec<PeerRow>) -> usize { let n = v.len(); drop(v); n }
