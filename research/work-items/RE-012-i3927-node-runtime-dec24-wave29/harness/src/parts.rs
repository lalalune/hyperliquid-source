//! The checkpoint transfer future whose release is 0x2a962a0, 0x2c845c0 and 0x5a3d030. Types are layout stand-ins.
use std::{collections::BTreeMap, future::Future, hint::black_box, pin::Pin, task::{Context, Poll}};

/// Value of `N` words with an out-of-line release that may unwind.
#[repr(C)]
pub struct Held<const ID: usize, const N: usize>([u64; N]);
impl<const ID: usize, const N: usize> Drop for Held<ID, N> {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(ID) == 1 {
            panic!();
        }
        black_box(&mut self.0);
    }
}
/// Future that owns such a value.
pub struct Leaf<const ID: usize, const N: usize>(Held<ID, N>);
impl<const ID: usize, const N: usize> Future for Leaf<ID, N> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        if black_box(false) { Poll::Ready(()) } else { Poll::Pending }
    }
}
fn held<const ID: usize, const N: usize>() -> Held<ID, N> {
    Held(black_box([0; N]))
}
fn leaf<const ID: usize, const N: usize>() -> Leaf<ID, N> {
    Leaf(held())
}

/// 0x98 bytes; its release is 0x2ab9750 in the node.
#[repr(C)]
pub struct Stream {
    buf: std::mem::ManuallyDrop<Vec<u8>>,
    rest: [u64; 16],
}
impl Drop for Stream {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(3) == 1 {
            panic!();
        }
        black_box(&mut self.rest);
    }
}
/// One table, kept as a row list or as a tree.
pub enum Table {
    Tree(BTreeMap<u64, [u64; 11]>),
    Rows(Vec<[u64; 12]>, u64),
}
/// Its release is 0x2ac9060 in the node.
#[repr(C)]
pub struct Tables {
    a: Table,
    b: Table,
    rest: [u64; 10],
}
/// Two row lists, a pair of tables, or a boxed block.
pub enum Payload {
    Lists(Vec<[u64; 9]>, Vec<[u64; 9]>),
    Tables(Tables),
    Boxed(Box<[u64; 0x306]>),
}
pub struct Named {
    name: String,
    map: BTreeMap<String, String>,
}

unsafe extern "C" {
    fn free(p: *mut u8);
}
#[repr(C)]
pub struct Opts {
    outlive: Held<310, 4>,
    inner: *mut u8,
}
impl Drop for Opts {
    fn drop(&mut self) {
        unsafe { free(self.inner) }
    }
}
async fn body() {
    leaf::<311, 2>().await;
    std::future::ready(()).await;
    let h: Option<std::num::NonZeroU64> = black_box(None);
    let h2: Option<std::num::NonZeroU64> = black_box(None);
    let s: String = black_box(String::new());
    let g: [u64; 2] = black_box([0; 2]);
    leaf::<312, 56>().await;
    black_box(s);
    black_box((h, h2, g));
}
async fn framed(f: bool) {
    body().await;
    black_box(f);
}
async fn request() {
    framed(black_box(true)).await;
}
/// 0x2ac6d10 (297 bytes) is the release of this future's node counterpart (matched in the p01 packet).
pub async fn with_db(u: [u64; 8]) {
    black_box(u);
    let opts = Opts { outlive: held(), inner: black_box(std::ptr::null_mut()) };
    let path: String = black_box(String::new());
    let db: Held<313, 30> = held();
    request().await;
    black_box((&opts, &path, &db));
}
async fn send(u: [u64; 4]) {
    black_box(u);
    let path: String = black_box(String::new());
    with_db(black_box([0; 8])).await;
    black_box(&path);
}
/// All arguments arrive as one value.
pub struct Reply {
    stream: Stream,
    name: String,
    payload: Payload,
    k: u64,
}
pub async fn transfer(reply: Reply) {
    let Reply { stream, mut name, k, payload } = reply;
    let q: [u64; 10] = black_box([1; 10]);
    let b: bool = black_box(true);
    if black_box(false) {
        drop(name);
    }
    name = black_box(String::new());
    let named = Named { name, map: base::map() };
    let worker = std::thread::spawn(|| base::done());
    send(black_box([0; 4])).await;
    if black_box(true) {
        base::stop(worker);
    }
    if black_box(true) {
        black_box(named);
    }
    if black_box(true) {
        black_box(payload);
    }
    black_box((&stream, &k, &q));
    black_box(b);
}
/// Boxed, so that the body and its release are compiled in this unit.
pub fn boxed(reply: Reply) -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(transfer(reply))
}

/// A second user of the table pair keeps its release out of line, as in the node.
pub fn give(tables: Tables) {
    black_box(tables.rest);
}

/// Reading the current thread imports std's thread code, and with it `nounwind` on the release of a thread handle.
#[cfg(not(feature = "plain"))]
pub fn current() {
    black_box(std::thread::current().name());
}
