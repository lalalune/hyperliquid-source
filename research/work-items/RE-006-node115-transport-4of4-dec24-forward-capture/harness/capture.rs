//! The capture of the blocking forwarder, as a library crate. Layouts are those of #115, names are descriptive.
//! `Word` is the counter of the meter. No other crate of this program uses it, so this crate compiles its `Arc::drop_slow`.
//! With `--cfg shared` it is the counter type of the message crate, and that crate's copy is used.
#[cfg(shared)]
pub(crate) use std::sync::atomic::AtomicU64 as Word;
#[cfg(not(shared))]
pub(crate) use std::sync::atomic::AtomicUsize as Word;
use links_up::Links;
use messages::Task;
use std::{hint::black_box, sync::Arc};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};

#[repr(C)]
// Keep the counted task sender as one independently released field.
struct Pair(UnboundedSender<Task>, Arc<Word>, [u64; 3]);

#[repr(C)]
// Words with no observed drop are opaque. Field boundaries follow the capture.
struct Forward(
    UnboundedReceiver<Task>,
    Arc<Word>,
    [u64; 2],
    Links,
    [u64; 3],
    Pair,
);
const _: () = assert!(size_of::<Forward>() == 152);
pub fn keep() {
    pad::keep();
    black_box(std::ptr::drop_in_place::<Task> as *const ());
    black_box(std::ptr::drop_in_place::<Forward> as *const ());
    black_box(std::ptr::drop_in_place::<Pair> as *const ());
    black_box(std::ptr::drop_in_place::<Links> as *const ());
    black_box(std::ptr::drop_in_place::<UnboundedReceiver<Task>> as *const ());
    black_box(links_up::kn as *const ());
    black_box(links_up::kf as *const ());
    black_box(links_up::kc as *const ());
}

/// Unrelated functions; they only set how the functions are spread over the codegen units.
mod pad { #[inline(never)] pub fn f<const N: usize>(n: usize, a: &[[u32; N]], y: [u32; N]) -> (Vec<[u32; N]>, Vec<[u32; N]>) { let mut v = vec![y; n]; v.extend_from_slice(a); v.insert(n / 2, a[0]); v.swap_remove(n / 3); v.resize(n * 2, y); let w = v.split_off(n); v.truncate(n); (v, w) }
#[inline(never)] pub fn keep() { std::hint::black_box([f::<1> as *const (), f::<2> as *const (), f::<3> as *const (), f::<4> as *const (), f::<5> as *const (), f::<6> as *const (), f::<7> as *const (), f::<8> as *const (), f::<9> as *const (), f::<10> as *const (), f::<11> as *const (), f::<12> as *const (), f::<13> as *const (), f::<14> as *const (), f::<15> as *const (), f::<16> as *const (), f::<17> as *const (), f::<18> as *const (), f::<19> as *const (), f::<20> as *const ()]); } }

/// Two counted senders, reused from RE-008-node115-consensus-composite-drop-5a5ba50 (MIT).
mod links_up {
use std::num::NonZeroU32;
use super::Word;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::sync::mpsc;

pub type Bytes = Arc<Vec<u8>>;
pub struct Body(pub [u64; 4]);
pub struct Row(pub [u64; 4]);
pub enum Frame {
    Plain(Bytes),
    Split(Arc<Body>, Arc<Vec<Row>>),
}

#[repr(C)]
pub struct Numbered<T>(pub NonZeroU32, pub u64, pub T);

pub struct Counted<S> {
    pub end: S,
    pub counter: Arc<Word>,
}

#[repr(C)]
pub struct Links {
    pub numbered: Counted<mpsc::UnboundedSender<Numbered<Frame>>>,
    pub fixed: [u64; 3],
    pub plain: Counted<mpsc::UnboundedSender<Frame>>,
}

pub fn chan_f() -> (mpsc::UnboundedSender<Frame>, mpsc::UnboundedReceiver<Frame>) {
    mpsc::unbounded_channel()
}

pub fn chan_n() -> (
    mpsc::UnboundedSender<Numbered<Frame>>,
    mpsc::UnboundedReceiver<Numbered<Frame>>,
) {
    mpsc::unbounded_channel()
}

pub fn kn(t: mpsc::UnboundedSender<Numbered<Frame>>) -> bool {
    let closed = t.is_closed();
    drop(t);
    closed
}

pub fn kf(t: mpsc::UnboundedSender<Frame>) -> bool {
    let closed = t.is_closed();
    drop(t);
    closed
}

pub fn kc(counter: Arc<Word>) -> usize {
    let value = counter.load(Ordering::Relaxed) as usize;
    drop(counter);
    value
}
}
