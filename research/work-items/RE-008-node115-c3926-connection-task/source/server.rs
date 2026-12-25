//! Model of how a node #115 consensus server admits an accepted connection and reads its frames. MIT.
//! `Accepted::admit` and the poll of its task are compared. The map entry, the spawn, the frame reader, the
//! limiter, the sender and the drop bodies are stand-ins.
//! This is a library crate, as in #115: shared generic functions are then reached through the GOT.
#![allow(dead_code)] // Stand-in fields only give the types their size and drop code.
use parking_lot::Mutex;
use std::alloc::{GlobalAlloc, Layout};
use std::future::Future;
use std::hint::black_box;
use std::collections::{BTreeMap, VecDeque};
use std::mem::ManuallyDrop;
use std::ptr::NonNull;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::sync::mpsc::UnboundedSender;

/// Sized jemalloc entry points under their prefixed names.
struct SizedAlloc;
unsafe extern "C" {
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
            0 => unsafe { _rjem_malloc(layout.size()) },
            flags => unsafe { _rjem_mallocx(layout.size(), flags) },
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), align_flags(&layout)) }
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
macro_rules! fill { ($e:expr) => {{ seven!($e); seven!($e); seven!($e); seven!($e); seven!($e); seven!($e) }}; }
macro_rules! seven { ($e:expr) => {{ $e; $e; $e; $e; $e; $e; $e }}; }

/// Map that is a sorted ring while small and a tree after that.
pub enum L1Map<K, V> { Tree(BTreeMap<K, V>), Ring(VecDeque<(K, V)>) }
pub struct Entry<'a, K, V> { map: &'a mut L1Map<K, V>, key: K, at: [u64; 4] }
impl<K: Ord, V: Default> L1Map<K, V> {
    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        fill!(check(&(&self, &key)));
        Entry { map: self, key, at: black_box([0; 4]) }
    }
}
impl<K: Ord, V> L1Map<K, V> {
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        match self {
            Self::Tree(tree) => tree.get_mut(key),
            Self::Ring(ring) => {
                let at = ring.binary_search_by(|row| row.0.cmp(key)).ok()?;
                ring.get_mut(at).map(|row| &mut row.1)
            }
        }
    }
}
fn find<K: Ord, V>(ring: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
    ring.binary_search_by(|row| row.0.cmp(key))
}
impl<'a, K: Ord, V: Default> Entry<'a, K, V> {
    pub fn or_default(self) -> &'a mut V {
        fill!(check(&(&self.map, &self.key, &self.at)));
        match self.map {
            L1Map::Tree(tree) => tree.entry(self.key).or_default(),
            L1Map::Ring(ring) => { let at = find(ring, &self.key).unwrap_or(0); &mut ring[at].1 },
        }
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
pub struct Handles { pub a: Arc<[u64; 4]>, pub b: Arc<Vec<u64>>, pub c: Arc<Mutex<Vec<u32>>> }
pub struct Named { pub name: String, pub stats: Arc<Mutex<Vec<String>>>, pub net: Handles, pub ip: Ipv4Addr }
pub struct Plain { pub net: Handles, pub from: Address }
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

/// Thin error whose first word leads to its drop function.
pub struct Error(NonNull<&'static ErrorTable>);
pub struct ErrorTable { drop: unsafe fn(NonNull<&'static ErrorTable>) }
unsafe impl Send for Error {}
unsafe impl Sync for Error {}
impl Drop for Error {
    #[inline]
    fn drop(&mut self) { unsafe { (self.0.as_ref().drop)(self.0) } }
}

pub struct Timer<const N: usize>([u64; N]);
impl<const N: usize> Drop for Timer<N> {
    #[inline(always)]
    fn drop(&mut self) { stop(self) }
}
fn stop<const N: usize>(timer: &mut Timer<N>) { fill!(check(&*timer)); }
struct Buffer<'a>(&'a mut ManuallyDrop<Vec<u8>>);
impl Drop for Buffer<'_> {
    fn drop(&mut self) { unsafe { ManuallyDrop::drop(self.0) } }
}
struct Clear<'a>(&'a mut u8);
impl Drop for Clear<'_> {
    fn drop(&mut self) { *self.0 = 0; }
}
#[repr(C)]
pub struct Payload([u64; 2], ManuallyDrop<Vec<u8>>, [u64; 2], ManuallyDrop<Timer<54>>);
#[repr(C)]
pub union Phase { none: (), header: ManuallyDrop<Timer<61>>, payload: ManuallyDrop<Payload> }
type Rest = [std::mem::MaybeUninit<u8>; 32];
/// Frame reader. Only its layout, its drop and its result are modelled.
#[repr(C)]
pub struct Reader<'a, S> {
    conn: &'a mut S,
    known: bool,
    label: &'a str,
    limit: u64,
    rest: Rest,
    state: u8,
    flag: std::mem::MaybeUninit<u8>,
    phase: Phase,
}
impl<S> Drop for Reader<'_, S> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            match self.state {
                3 => ManuallyDrop::drop(&mut self.phase.header),
                5 => {
                    let _flag = Clear(self.flag.assume_init_mut());
                    let payload = &mut *self.phase.payload;
                    let _buffer = Buffer(&mut payload.1);
                    ManuallyDrop::drop(&mut payload.3);
                }
                _ => (),
            }
        }
    }
}
#[inline(always)]
fn read<'a, S>(conn: &'a mut S, known: bool, label: &'a str, limit: u64) -> Reader<'a, S> {
    Reader { conn, known, label, limit, rest: [const { std::mem::MaybeUninit::uninit() }; 32], state: 0,
             flag: std::mem::MaybeUninit::uninit(), phase: Phase { none: () } }
}
fn poll_read<S>(reader: &mut Reader<S>, cx: &mut Context) -> Poll<Result<Vec<u8>, Error>> {
    fill!(check(&(&reader, &cx)));
    black_box(Poll::Pending)
}
impl<S> Future for Reader<'_, S> {
    type Output = Result<Vec<u8>, Error>;
    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        poll_read(unsafe { self.get_unchecked_mut() }, cx)
    }
}

pub mod clock {
    use super::*;
    pub struct Time(pub [u32; 3]);
    #[inline(never)]
    pub fn now() -> Time { check(&()); Time(black_box([0; 3])) }
}
/// The word of an `Arc`, as a by-reference `Arc` argument is passed after argument promotion.
#[inline(always)]
fn raw<A>(a: &Arc<A>) -> NonNull<()> { unsafe { std::ptr::read((a as *const Arc<A>).cast()) } }
/// True if a frame of this size is over the sender's limit.
#[inline(always)]
fn over<A, B>(a: &Arc<A>, b: &Arc<B>, from: Address, size: usize, cap: u64, now: &clock::Time) -> bool {
    limited(raw(a), &**b, from, size, cap, now)
}
fn limited<B>(a: NonNull<()>, b: &B, from: Address, size: usize, cap: u64, now: &clock::Time) -> bool {
    fill!(check(&(a, b, &from, size, cap, now)));
    black_box(false)
}
#[derive(Clone, Copy)]
pub struct Address(pub [u8; 20]);

impl<T> Counted<T> {
    #[track_caller]
    pub fn send(&self, value: T) -> Result<(), u8> {
        let site = std::panic::Location::caller();
        fill!(check(&(&self.end, &value, site)));
        self.end.send(value).map_err(|_| 1)
    }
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
pub trait Site<T> {
    /// Uses one received frame.
    fn take(&self, bytes: Vec<u8>) -> Option<T>;
    /// Only the exact address 127.0.0.1 is exempt.
    fn exempt(ip: IpAddr) -> bool {
        ip == IpAddr::V4(Ipv4Addr::LOCALHOST)
    }
}
impl Site<[u64; 6]> for Named {
    #[inline]
    fn take(&self, bytes: Vec<u8>) -> Option<[u64; 6]> { check(&bytes); black_box(None) }
}
impl Site<Vec<u8>> for Plain {
    #[inline]
    fn take(&self, bytes: Vec<u8>) -> Option<Vec<u8>> {
        let now = clock::now();
        if over(&self.net.a, &self.net.b, self.from, bytes.len(), 10_000, &now) { return None; }
        Some(bytes)
    }
}

impl<C: Site<T> + Send + Sync + 'static, T: Send + 'static> Accepted<C, T> {
    /// Counts the connection for its address and port, then starts its task. A third connection from one
    /// address is refused, and everything captured for it is dropped.
    ///
    /// The task reads frames until the reader fails. It sends on what the site makes of each frame, and gives
    /// the count back at the end.
    pub fn admit(self) {
        let Self { mut conn, sender, ctx, peer, counts, name, addr, known } = self;
        let ip = addr.ip();
        let port = conn.port;
        {
            let mut counts = counts.lock();
            let count = counts.entry((ip, port)).or_default();
            if !C::exempt(ip) && *count >= 2 { return; }
            *count = count.saturating_add(1);
        }
        task::spawn(async move {
            loop {
                let frame = read(&mut conn, known, &format!("consensus connection bytes {ip}:{port}"), 0xa7_d8c0).await;
                match frame {
                    Ok(bytes) => if let Some(message) = ctx.take(bytes) { let _ = sender.send(message); },
                    Err(_) => {
                        // Captured by #115's task, but not used on any path of the compared instance.
                        let _ = (&peer, name, addr);
                        break;
                    }
                }
            }
            let mut counts = counts.lock();
            if let Some(count) = counts.get_mut(&(ip, port)) { *count = count.saturating_sub(1); }
        });
    }
}

/// Second callers, as #115 has: a function with one caller would be inlined whatever its size.
#[inline(never)]
fn others(plain: &Plain, sender: &Counted<Vec<u8>>, now: &clock::Time, reader: &mut Reader<Conn>, cx: &mut Context) {
    black_box(over(&plain.net.a, &plain.net.b, plain.from, 1, 2, now));
    let _ = sender.send(Vec::new());
    let _ = black_box(poll_read(reader, cx));
}
/// Keeps both instances alive.
#[inline(never)]
pub fn run() {
    black_box(others as fn(_, _, _, _, _));
    black_box((
        Accepted::<Named, [u64; 6]>::admit as fn(_),
        Accepted::<Plain, Vec<u8>>::admit as fn(_),
    ));
}
