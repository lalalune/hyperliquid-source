//! Stand-ins for the parts of other crates that the accept loop calls. Only layouts and arguments are used. MIT.
use parking_lot::Mutex;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::net::{IpAddr, SocketAddr};
use std::panic::Location;
use std::sync::{Arc, LazyLock, atomic::AtomicU64};
use tokio::sync::mpsc::UnboundedSender;
/// Uses a value and may panic, as the real callees may.
#[inline(never)]
pub fn check<T>(value: &T) { black_box(value); assert!(black_box(true)); }
/// Repeats a call until a stand-in is too large to inline.
#[macro_export]
macro_rules! seven { ($e:expr) => {{ $e; $e; $e; $e; $e; $e; $e }}; }
#[macro_export]
macro_rules! fill { ($e:expr) => {{ $crate::seven!($crate::seven!($e)) }}; }

/// Map that is a sorted ring while small and a tree after that.
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
impl<K, V> Default for L1Map<K, V> { fn default() -> Self { Self::Small(VecDeque::new()) } }

/// Mode of the build, computed on first use.
static MODE: LazyLock<String> = LazyLock::new(|| { check(&()); String::new() });
pub fn build_mode() -> &'static str { &MODE }

/// Listener of one port, 40 bytes.
pub struct Listener { pub io: Io, pub port: u16 }
pub struct Io { pub registration: Registration, pub fd: Option<std::os::fd::OwnedFd> }
/// Handle of one of two runtimes.
pub enum Handle { One(Arc<u64>), Many(Arc<u32>) }
pub struct Registration { pub handle: Handle, pub shared: Arc<[u64; 4]> }
impl Drop for Registration { fn drop(&mut self) { check(&*self); check(&self.shared) } }
/// Accepted stream with the port it was accepted on.
pub struct Conn { pub parts: Parts, pub port: u16 }
pub struct Parts { pub a: Vec<String>, pub b: Vec<String>, pub c: Vec<String>, pub d: Vec<String>, pub token: Token }
/// Registration that its drop hands to code that may keep the address.
pub struct Token(pub [u64; 6]);
impl Drop for Token { #[inline] fn drop(&mut self) { check(&*self); } }

#[derive(Clone, Copy)]
pub struct Address(pub [u8; 20]);
#[derive(Clone, Copy)]
pub struct Time(pub [u32; 3]);

/// Limit of connections, in all and per address.
pub struct Pool { global: Arc<[u64; 5]>, map: L1Map<IpAddr, Arc<u64>>, rest: [u64; 95] }
pub struct Permit { global: Arc<[u64; 5]>, n: u64, local: Arc<[u64; 5]>, m: u64 }
impl Pool {
    #[inline(never)]
    pub fn new(global: usize, each: usize, name: &str) -> Self {
        check(&(global, each, name));
        Self { global: Arc::new([0; 5]), map: L1Map::default(), rest: black_box([0; 95]) }
    }
    #[inline(never)]
    pub fn try_acquire_owned(&self, ip: &IpAddr) -> Option<Permit> { check(&(&self.global, &self.map, &self.rest, ip)); black_box(None) }
}

pub enum Label { Fixed(&'static str), Numbered(u64, u64) }
/// Eight bytes of lock state before the value.
#[repr(C)]
pub struct Lock<T> { state: std::cell::Cell<u64>, pub value: std::cell::UnsafeCell<T> }
pub struct Firewall { pub words: [u64; 34], pub list: Vec<u64> }
/// Lock whose waits are measured.
#[repr(C)]
pub struct Timed<T> { pub data: Lock<T>, pub stats: [u64; 12] }
unsafe impl<T> Sync for Timed<T> {}
#[track_caller]
pub fn scope<R, F: FnOnce() -> R>(stats: &[u64; 12], body: F, kind: Option<&u64>) -> R {
    fill!(check(&(stats, kind, Location::caller())));
    body()
}

/// Sender with a count of the messages under way.
pub struct Counted<T> { pub end: UnboundedSender<T>, pub counter: Arc<AtomicU64>, pub limit: u64, pub label: &'static str }
impl<T> Clone for Counted<T> {
    fn clone(&self) -> Self { Self { end: self.end.clone(), counter: self.counter.clone(), limit: self.limit, label: self.label } }
}
/// Log of refused connections.
pub struct Writer { pub words: [u64; 22], pub text: Vec<u64> }
/// The text comes first in #115. By its niche the address would.
#[repr(C)]
pub struct Refusal { pub reason: &'static str, pub from: SocketAddr }
pub type Rejections = Mutex<Writer>;
#[inline(never)]
pub fn roots() { check(&build_mode()); }
