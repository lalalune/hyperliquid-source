#![forbid(unsafe_code)]
//! Stand-in for the crates that own the lock, the clock, the cache and the boxed state queries.
use std::future::Future;
use std::hint::black_box;
use std::panic::Location;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

pub type BoxFuture<'a, R> = Pin<Box<dyn Future<Output = R> + Send + 'a>>;
pub type Address = [u8; 20];

/// Zero-sized value held across the refresh query. Its type, name and purpose are not known; only the
/// shape of its destructor shows: no state and no code, but more than one block before inlining.
pub struct Scope;
impl Drop for Scope {
    #[inline]
    fn drop(&mut self) {
        drop(Box::new(()));
    }
}

/// Wall clock in whole Unix milliseconds, floored at zero.
#[inline]
pub fn now_millis() -> u64 {
    chrono::Utc::now().naive_utc().and_utc().timestamp_millis().max(0) as u64
}

/// Name recorded with one lock scope.
pub enum Label {
    Name(&'static str),
    Pair(u64, u64),
}

pub struct LockId {
    pub words: [u64; 4],
    pub enabled: bool,
}

/// Runs `run`, recording the lock and its caller first.
#[track_caller]
pub fn track<R>(id: &LockId, run: impl FnOnce() -> R, worker_allowed: bool) -> R {
    if !id.enabled {
        return run();
    }
    let caller = Location::caller();
    let mut held = black_box(Vec::<(u64, u32, bool)>::new());
    for word in id.words {
        if held.iter().any(|row| row.0 == word) {
            held.push((word.rotate_left(7), caller.line(), worker_allowed));
        }
        held.push((word, caller.line(), worker_allowed));
    }
    black_box((&held, caller.file()));
    let result = run();
    held.clear();
    black_box(&held);
    result
}

/// Lock inside its owner, with the lock identity at 0x130.
#[repr(C)]
pub struct Lock<T> {
    stats: [u64; 38],
    id: LockId,
    more: [u64; 170],
    data: RwLock<T>,
}

impl<T> Lock<T> {
    pub fn new(data: T) -> Self {
        Lock { stats: [0; 38], id: LockId { words: [0; 4], enabled: black_box(true) }, more: [0; 170], data: RwLock::new(data) }
    }

    #[inline]
    #[track_caller]
    pub fn read<R>(&self, label: &'static str, run: impl FnOnce(&T) -> R) -> R {
        let label = Label::Name(label);
        track(&self.id, || self.locked_read(run, &label), false)
    }

    #[inline]
    #[track_caller]
    pub fn write<R>(&self, label: &'static str, run: impl FnOnce(&mut T) -> R) -> R {
        let label = Label::Name(label);
        track(&self.id, || self.locked_write(run, &label), false)
    }

    #[inline(never)]
    fn locked_read<R>(&self, run: impl FnOnce(&T) -> R, label: &Label) -> R {
        black_box(label);
        run(&self.data.read().unwrap())
    }

    #[inline(never)]
    fn locked_write<R>(&self, run: impl FnOnce(&mut T) -> R, label: &Label) -> R {
        black_box(label);
        run(&mut self.data.write().unwrap())
    }
}

#[derive(Clone)]
pub struct Summary {
    pub name: String,
    pub leader: Address,
    pub created: u64,
}

#[repr(C)]
pub struct Caches {
    pub roles: Lock<[u64; 8]>,
    pub small_vaults: Lock<Vec<Summary>>,
}

#[repr(C)]
pub struct Handler {
    pub state: Arc<Lock<u64>>,
    pub caches: Arc<Caches>,
}

/// The byte the node keeps at 0x28 of each boxed query: dropped without any code.
struct Flag(#[allow(dead_code)] bool);
impl Drop for Flag {
    #[inline(always)]
    fn drop(&mut self) {}
}

#[inline(never)]
fn answer<R: Default, const N: usize>(state: &Lock<u64>, label: &str) -> R {
    black_box((state, label, N));
    if black_box(false) {
        panic!("answer");
    }
    black_box(R::default())
}

macro_rules! methods {
    ($($outer:ident $inner:ident => $reply:ty, $id:literal;)*) => { impl Handler { $(
        #[inline(never)]
        fn $inner<'a>(&'a self, label: &'a str) -> BoxFuture<'a, $reply> {
            Box::pin(async move {
                let label = label;
                answer::<_, $id>(&self.state, label)
            })
        }
        #[inline]
        pub fn $outer<'a>(&'a self, label: &'a str) -> BoxFuture<'a, $reply> {
            Box::pin(async move {
                let this = self;
                let _flag = Flag(false);
                let label = label;
                this.$inner(label).await
            })
        }
    )* } };
}
methods! {
    num_vaults load_num_vaults => u64, 1;
    compute_summaries load_summaries => Vec<Summary>, 2;
}
