//! Shared helpers of the task. Only the map and the call shapes are claimed.
use std::{
    collections::{btree_map, vec_deque, BTreeMap, VecDeque},
    future::Future,
    hint::black_box,
    pin::Pin,
    sync::Once,
    time::Duration,
};

extern "Rust" {
    /// Opaque work that may unwind. Defined by the binary.
    fn opaque(p: *const u8);
}

/// The outer and inner delay futures of src/net-utils/src/tcp/listener.rs.
pub async fn sleep_seconds(seconds: f64) {
    match &seconds {
        0.0 => (),
        delay => wait(*delay).await,
    }
}

async fn wait(seconds: f64) {
    tokio::time::sleep(Duration::from_secs_f64(seconds)).await;
}

pub type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

static INIT: Once = Once::new();

#[inline(never)]
fn observers() {
    unsafe { opaque(std::ptr::null()) }
}

/// Stand-in for 0x15d6730.
#[inline(never)]
fn spawn_boxed(name: &str, forever: bool, task: Task) {
    unsafe { opaque(name.as_ptr()) };
    let _task = black_box((name.to_owned(), forever, task));
}

pub fn spawn<F: Future<Output = ()> + Send + 'static>(name: &str, task: F) {
    launch(name, Box::pin(task))
}

/// Not generic, so the private static and the private helper stay hidden.
pub fn launch(name: &str, task: Task) {
    INIT.call_once(|| observers());
    spawn_boxed(name, true, task)
}

/// Another user of the helper keeps its arguments variable.
#[inline(never)]
pub fn other_spawn(name: &str, forever: bool, task: Task) {
    spawn_boxed(name, forever, task)
}

/// A map that keeps its entries in a deque until there are many.
#[derive(Clone)]
pub struct L1Map<K, V> {
    entries: Entries<K, V>,
}

#[derive(Clone)]
enum Entries<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum L1MapIter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for L1MapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            L1MapIter::Small(entries) => entries.next().map(|(k, v)| (k, v)),
            L1MapIter::Large(entries) => entries.next(),
        }
    }
}

impl<K, V> L1Map<K, V> {
    pub fn len(&self) -> usize {
        match &self.entries {
            Entries::Small(entries) => entries.len(),
            Entries::Large(entries) => entries.len(),
        }
    }

    pub fn iter(&self) -> L1MapIter<'_, K, V> {
        match &self.entries {
            Entries::Small(entries) => L1MapIter::Small(entries.iter()),
            Entries::Large(entries) => L1MapIter::Large(entries.iter()),
        }
    }
}

impl<K: PartialEq, V: PartialEq> PartialEq for L1Map<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}
