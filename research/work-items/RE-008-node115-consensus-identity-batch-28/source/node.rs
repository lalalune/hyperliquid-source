//! Model of how a node #115 consensus server sends a message to all peers or to one. MIT.
//! `Node::broadcast` and `Node::send` are compared. The network, lock and encoder bodies are stand-ins.
//! This is a library crate, as in #115: shared generic functions are then reached through the GOT.
use messages::*;
use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
use std::panic::Location;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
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

pub enum SendError { Closed, Full, Late, Lost, Other }

/// A sender that counts queued values.
pub struct Counted<T> {
    pub end: mpsc::UnboundedSender<T>,
    pub counter: Arc<AtomicU64>,
    pub fixed: [u64; 3],
}
impl<T> Counted<T> {
    /// Counts first. If the channel is closed, drops the value and takes the count back.
    #[inline]
    pub fn send(&self, value: T) -> Result<(), SendError> {
        self.counter.fetch_add(1, Ordering::SeqCst);
        let sent = self.end.send(value).map_err(|_| SendError::Closed);
        if sent.is_err() {
            self.counter.fetch_sub(1, Ordering::SeqCst);
        }
        sent
    }
}

pub mod network {
    use super::*;

    /// Uses a value and may panic, as the real callees may.
    #[inline(never)]
    fn check<T>(value: &T) {
        black_box(value);
        assert!(black_box(true));
    }

    /// Repeats a call until the stand-in is too large to inline. `inline(never)` would export it instead.
    macro_rules! fill {
        ($e:expr) => {{ $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e; $e }};
    }

    /// Name of an operation, read while the lock is held.
    pub enum Key { Name(&'static str), Field { group: u64, index: u64 } }
    impl From<&'static str> for Key {
        #[inline]
        fn from(name: &'static str) -> Key { Key::Name(name) }
    }

    #[repr(C)]
    pub struct Network { pub head: [u64; 38], pub lock: Lock }
    pub struct Lock { pub words: [u64; 8] }
    impl Lock {
        #[track_caller]
        pub fn scope<R>(&self, work: impl FnOnce() -> R, exempt: bool) -> R {
            let site = Location::caller();
            fill!(check(&(self, site, exempt)));
            work()
        }
    }

    #[inline(never)]
    fn deliver(network: &Network, dest: &Address, message: &Addressed, label: &String, key: &Key) {
        check(&(network, dest, message, label, key));
    }
    #[inline(never)]
    fn publish(network: &Network, bytes: Bytes, key: &Key) {
        check(&(network, bytes, key));
    }
    pub fn encode<T>(message: &T, blocking: bool, label: &str) -> Vec<u8> {
        fill!(check(&(message, blocking, label)));
        black_box(Vec::new())
    }

    impl Network {
        #[inline]
        #[track_caller]
        pub fn send(&self, dest: &Address, message: &Addressed, label: &String, exempt: bool) {
            let key = Key::from("send_to_destination");
            self.lock.scope(|| deliver(self, dest, message, label, &key), exempt)
        }
        #[inline]
        #[track_caller]
        pub fn broadcast(&self, bytes: Bytes, exempt: bool) {
            let key = Key::from("broadcast");
            self.lock.scope(|| publish(self, bytes, &key), exempt)
        }
    }
}

pub mod codec {
    use super::{network::encode, *};

    /// Encodes a message once for all receivers. The result is an `Arc` whose counts and value are
    /// written as one literal, because `Arc::new` gives other code. See the packet's limits.
    pub fn encode_shared(message: &Addressed, blocking: bool, label: &str) -> Bytes {
        let shared = Box::new(Shared {
            strong: AtomicUsize::new(1),
            weak: AtomicUsize::new(1),
            data: encode(message, blocking, label),
        });
        unsafe { Arc::from_raw(&raw const (*Box::into_raw(shared)).data) }
    }
    /// Other owners of shared encodings. They steer the split into codegen units.
    pub fn first(message: &Addressed, label: &str) -> Bytes {
        Arc::new(encode(message, false, label))
    }
    pub fn second(message: &Addressed, label: &str) -> Bytes {
        Arc::new(encode(message, true, label))
    }
    pub fn third(message: &Addressed, label: &str) -> Bytes {
        Arc::new(encode(message, false, label))
    }
    pub fn fourth(message: &Addressed, label: &str) -> Bytes {
        Arc::new(encode(message, false, label))
    }
}

use network::{Key, Network};

#[repr(C)]
pub struct Node {
    pub head: [u64; 12],
    pub tasks: Counted<Task>,
    pub mid: [u64; 5],
    pub network: Arc<Network>,
    pub tail: [u64; 21],
    pub address: Address,
}

impl Node {
    /// Queues a message for this node itself.
    #[inline]
    fn loopback(&self, message: Addressed) {
        let _ = self.tasks.send(Task::Send(Box::new(message)));
    }

    /// Sends a message to one validator, which may be this node.
    #[inline(never)]
    pub fn send(&self, message: Message, dest: &Address) {
        let me = self.address;
        let label = format!("consensus send {}", message.kind());
        let message = Addressed { message, from: self.address };
        if *dest == me {
            self.loopback(message);
        } else {
            self.network.send(dest, &message, &label, false);
        }
    }

    /// Queues a message for this node itself and sends it to every peer, encoded once.
    #[inline(never)]
    pub fn broadcast(&self, message: Message) {
        let label = format!("consensus broadcast {}", message.kind());
        let message = Addressed { message, from: self.address };
        let bytes = codec::encode_shared(&message, false, &label);
        self.loopback(message);
        self.network.broadcast(bytes, false);
    }
}

/// Other users of the same functions. They keep calls and arguments as they are in #115.
pub mod other {
    use super::*;

    #[inline(never)]
    pub fn ask(node: &Node, i: u64, dest: Address, label: String, message: &Addressed) {
        node.network.send(&dest, message, &label, i == 7);
        black_box(Key::Field { group: i, index: i });
        let _ = node.tasks.send(Task::Tick([i; 6]));
    }
    #[inline(never)]
    pub fn drops(tasks: &mut Vec<Task>, task: Task, messages: &mut Vec<Addressed>, message: Addressed) {
        tasks.clear();
        drop(task);
        messages.clear();
        drop(message);
    }
}

/// Keeps the compared functions and the other users alive.
pub fn run() {
    black_box((
        Node::send as fn(_, _, _),
        Node::broadcast as fn(_, _),
        other::ask as fn(_, _, _, _, _),
        other::drops as fn(_, _, _, _),
        codec::first as fn(_, _) -> _,
        codec::second as fn(_, _) -> _,
        codec::third as fn(_, _) -> _,
        codec::fourth as fn(_, _) -> _,
    ));
}
