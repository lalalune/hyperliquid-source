//! Model of how a node #115 consensus server admits one accepted connection. MIT.
//! `Accepted::admit` is compared. The map, the spawn and the drop bodies are stand-ins.
//! This is a library crate, as in #115: shared generic functions are then reached through the GOT.
#![allow(dead_code)] // Stand-in fields only give the types their size and drop code.
use parking_lot::Mutex;
use std::alloc::{GlobalAlloc, Layout};
use std::future::Future;
use std::hint::black_box;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::sync::mpsc::UnboundedSender;

/// Sized jemalloc entry points under their prefixed names.
struct SizedAlloc;
extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
#[inline(always)]
fn align_flags(layout: &Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() { 0 } else { layout.align().trailing_zeros() as i32 }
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

/// Uses a value and may panic, as the real callees may.
#[inline(never)]
fn check<T>(value: &T) {
    black_box(value);
    assert!(black_box(true));
}
/// Repeats a call until a stand-in is too large to inline.
macro_rules! fill { ($e:expr) => {{ $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e }}; }

/// Per-address map. Bodies are stand-ins.
pub struct L1Map<K, V> { ring: std::collections::VecDeque<(K, V)>, tree: Vec<(K, V)> }
pub struct Entry<'a, K, V> { map: &'a mut L1Map<K, V>, key: K, at: [u64; 4] }
impl<K, V: Default> L1Map<K, V> {
    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        fill!(check(&(&self, &key)));
        Entry { map: self, key, at: black_box([0; 4]) }
    }
}
impl<'a, K, V: Default> Entry<'a, K, V> {
    pub fn or_default(self) -> &'a mut V {
        fill!(check(&(&self.map, &self.key, &self.at)));
        let map = self.map;
        &mut map.tree[self.at[0] as usize].1
    }
}
pub type Counts = Mutex<L1Map<(IpAddr, u16), u64>>;

/// Accepted stream with the port it was accepted on.
pub struct Conn { pub io: Io, pub port: u16 }
pub struct Io { pub a: Vec<String>, pub b: Vec<String>, pub c: Vec<String>, pub d: Vec<String>, pub token: Token }
/// Registration that its drop hands to code that may keep the address.
pub struct Token([u64; 6]);
impl Drop for Token { #[inline] fn drop(&mut self) { check(&*self); } }

pub struct Counted<T> { pub end: UnboundedSender<T>, pub counter: Arc<AtomicU64>, pub fixed: [u64; 3] }
pub struct Handles { pub a: Arc<[u64; 4]>, pub b: Arc<Vec<u64>>, pub c: Arc<Mutex<Vec<u32>>>, pub me: Ipv4Addr }
pub struct Named { pub name: String, pub stats: Arc<Mutex<Vec<String>>>, pub net: Handles }
pub struct Plain { pub net: Handles, pub extra: [u32; 4] }
pub struct Peer { pub name: String, pub x: [u64; 2] }

pub mod task {
    use super::*;
    /// Stand-in for `tokio::spawn`, too large to inline.
    #[track_caller]
    pub fn spawn<F: Future<Output = ()> + Send + 'static>(future: F) -> tokio::task::JoinHandle<()> {
        let site = std::panic::Location::caller();
        fill!(fill!(check(&(&future, site))));
        tokio::spawn(future)
    }
}

/// Stands for the frame reader that the task awaits.
struct Read;
impl Future for Read {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<()> { check(&cx); Poll::Pending }
}

/// One accepted stream with everything its task needs.
pub struct Accepted<C, T> {
    pub conn: Conn,
    pub addr: SocketAddr,
    pub sender: Counted<T>,
    pub ctx: C,
    pub peer: Arc<Peer>,
    pub counts: Arc<Counts>,
    pub name: &'static str,
    pub known: bool,
}

/// What a listener captures for its tasks.
///
/// The loopback test is a trait method because #115 fits a test that rustc's MIR passes could not see
/// through. Written in place, MIR jump threading moves the refusal block and the bodies are 4 bytes short.
pub trait Site {
    /// Only the exact address 127.0.0.1 is exempt.
    fn exempt(ip: IpAddr) -> bool {
        ip == IpAddr::V4(Ipv4Addr::LOCALHOST)
    }
}
impl Site for Named {}
impl Site for Plain {}

impl<C: Site + Send + Sync + 'static, T: Send + 'static> Accepted<C, T> {
    /// Counts the connection for its address and port, then starts its task. A third connection from one
    /// address is refused, and everything captured for it is dropped.
    pub fn admit(self) {
        let Self { conn, sender, ctx, peer, counts, name, addr, known } = self;
        let ip = addr.ip();
        let port = conn.port;
        {
            let mut counts = counts.lock();
            let count = counts.entry((ip, port)).or_default();
            if !C::exempt(ip) && *count >= 2 { return; }
            *count = count.saturating_add(1);
        }
        task::spawn(async move {
            // Only the size and the position of the reader's state are modelled.
            let mut frame = MaybeUninit::<[u64; 0x4a]>::uninit();
            check(&(&conn, &mut frame));
            Read.await;
            check(&mut frame);
            Read.await;
            check(&mut frame);
            check(&(&conn, known, ip, port, &ctx, &sender, &peer, name, &addr));
            check(&counts);
        });
    }
}

/// Keeps both instances alive.
#[inline(never)]
pub fn run() {
    black_box((
        Accepted::<Named, [u64; 6]>::admit as fn(_),
        Accepted::<Plain, String>::admit as fn(_),
    ));
}
