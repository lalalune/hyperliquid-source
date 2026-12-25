//! Clean-room models of node #115 node-runtime profiled RwLock reads:
//! - 0x4fc1c60 (1,736 B): ValidatorMap::get -> Option<Ipv4Addr> under profiled RwLock
//! - 0x4fc2f30 (1,373 B): Counted profiled RwLock read reading a bool flag on owner's rayon ThreadPool
//! MIT licensed; only the matched FDEs are compared, other bodies are stand-ins.
#![allow(dead_code)]
use parking_lot::{RwLock, RwLockReadGuard};
use std::{
    alloc::{GlobalAlloc, Layout},
    collections::{BTreeMap, VecDeque},
    hint::black_box,
    net::Ipv4Addr,
    num::NonZeroUsize,
    sync::{
        LazyLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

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

#[inline(never)]
fn check<T>(value: &T) {
    black_box(value);
    assert!(black_box(true));
}
macro_rules! seven { ($e:expr) => {{ $e; $e; $e; $e; $e; $e; $e }}; }
macro_rules! fill { ($e:expr) => {{ seven!($e); seven!($e); seven!($e); seven!($e); seven!($e); seven!($e) }}; }

pub mod sampler {
    use super::*;
    #[repr(C)]
    pub struct Mode { pub opaque: [u64; 9], pub tag: u8 }
    pub static MODE: LazyLock<Mode> = LazyLock::new(|| black_box(Mode { opaque: [0; 9], tag: 0 }));
    #[inline(never)]
    pub fn sample_one_in(divisor: NonZeroUsize) -> bool { black_box(divisor.get()) == 1 }
    #[inline(never)]
    pub fn record(samples: &[u64; 30], mut site: [u64; 3], overlap: f64) { black_box((samples, &mut site, overlap)); }
    pub fn enabled() -> bool { matches!(MODE.tag, 14 | 15 | 19 | 20 | 21 | 22 | 32) }
    #[repr(C)]
    pub struct Profile(pub [u64; 4]);
    #[inline(never)]
    pub fn finish(profile: &Profile, site: &[u64; 3], pair: (u64, u64), wait: f64, held: f64) {
        assert!(black_box(wait) >= 0.0);
        black_box((profile, site, pair, held));
    }
}

static REPORT: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([0; 3]));

#[repr(C)]
pub struct Tracking { samples: [u64; 30], writer: AtomicU64, origin: Instant }

#[repr(C)]
pub struct Lock<S> {
    prefix: [u64; 5],
    tracking: Option<Tracking>,
    rest: [u64; 174],
    sample: bool,
    inner: RwLock<S>,
    enabled: bool,
}

#[repr(C)]
pub struct CLock<S> {
    head: [u64; 3],
    pair: (u64, u64),
    tracking: Option<Tracking>,
    rest: [u64; 174],
    sample: bool,
    inner: RwLock<S>,
    profile: sampler::Profile,
    enabled: bool,
    pool: &'static [u64; 17],
}

#[inline(always)]
fn elapsed(start: Instant, end: Instant) -> f64 {
    let seconds = end.duration_since(start).as_secs_f64();
    if seconds.is_finite() { seconds } else { 0.0 }
}
#[inline(always)]
fn nanos(t: &Tracking) -> u64 {
    t.origin.elapsed().as_nanos().try_into().unwrap_or(u64::MAX)
}

#[inline(always)]
fn inspect_l<S, T>(g: RwLockReadGuard<'_, S>, lock: &Lock<S>, read: impl FnOnce(&S) -> T) -> (T, Option<f64>) {
    let Some(t) = &lock.tracking else {
        let value = read(&g);
        drop(g);
        return (value, None);
    };
    let enter = nanos(t);
    let value = read(&g);
    let writer = t.writer.load(Ordering::Relaxed);
    let overlap = if writer != 0 {
        Some(nanos(t).saturating_sub(enter.max(writer)) as f64 / 1e9)
    } else {
        None
    };
    drop(g);
    (value, overlap)
}
#[inline(always)]
fn inspect_c<S, T>(g: RwLockReadGuard<'_, S>, lock: &CLock<S>, read: impl FnOnce(&S) -> T) -> (T, Option<f64>) {
    let Some(t) = &lock.tracking else {
        let value = read(&g);
        drop(g);
        return (value, None);
    };
    let enter = nanos(t);
    let value = read(&g);
    let writer = t.writer.load(Ordering::Relaxed);
    let overlap = if writer != 0 {
        Some(nanos(t).saturating_sub(enter.max(writer)) as f64 / 1e9)
    } else {
        None
    };
    drop(g);
    (value, overlap)
}

#[inline(always)]
fn timed_l<S, T>(lock: &Lock<S>, site: &[u64; 3], read: impl FnOnce(&S) -> T) -> T {
    let allow = lock.enabled;
    let start = Instant::now();
    let g = lock.inner.read();
    let acquired = Instant::now();
    let wait = elapsed(start, acquired);
    let (value, overlap) = inspect_l(g, lock, read);
    let held = elapsed(acquired, Instant::now());
    if allow && lock.sample {
        let _ = sampler::sample_one_in(NonZeroUsize::new(50).unwrap());
    }
    if let (Some(t), Some(o)) = (&lock.tracking, overlap) {
        sampler::record(&t.samples, *site, o);
    }
    if wait + held > 3.0 && sampler::enabled() {
        LazyLock::force(&REPORT);
    }
    value
}

#[inline(always)]
fn timed_c<S, T>(lock: &CLock<S>, site: &[u64; 3], read: impl FnOnce(&S) -> T) -> T {
    let allow = lock.enabled;
    let start = Instant::now();
    let g = lock.inner.read();
    let acquired = Instant::now();
    let wait = elapsed(start, acquired);
    let (value, overlap) = inspect_c(g, lock, read);
    let held = elapsed(acquired, Instant::now());
    if allow && lock.sample {
        let _ = sampler::sample_one_in(NonZeroUsize::new(50).unwrap());
    }
    if let (Some(t), Some(o)) = (&lock.tracking, overlap) {
        sampler::record(&t.samples, *site, o);
    }
    sampler::finish(&lock.profile, site, lock.pair, wait, held);
    value
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
pub mod map {
    use super::*;
    pub enum Map<K, V> {
        Ring(VecDeque<(K, V)>),
        Tree(BTreeMap<K, V>),
    }
    impl<K: Ord, V> Map<K, V> {
        pub fn get(&self, key: &K) -> Option<&V> {
            match self {
                Map::Ring(ring) => {
                    let at = ring.binary_search_by(|(k, _)| k.cmp(key));
                    at.ok().and_then(|at| ring.get(at)).map(|(_, value)| value)
                }
                Map::Tree(tree) => tree.get(key),
            }
        }
    }
}
use map::Map;
pub mod lookup {
    use super::*;
    pub fn index(map: &Map<Address, Ipv4Addr>, home: Address) -> Option<&Ipv4Addr> {
        map.get(&home)
    }
    pub fn bulk(x: &[u64; 4]) {
        fill!(check(&(x, x[1])));
        fill!(check(&(x[2], x[3])));
        fill!(check(&(x[0], x)));
    }
}
pub mod other {
    use super::*;
    #[inline(never)]
    pub fn others(map: &mut BTreeMap<Address, Ipv4Addr>, key: &Address) {
        black_box(map.get(key));
        black_box(map.contains_key(key));
        black_box(map.remove(key));
        black_box(map.get_mut(key));
        black_box(map.range(*key..).next());
    }
    pub fn tree() -> Map<Address, Ipv4Addr> {
        Map::Tree(BTreeMap::from([(Address([1; 20]), Ipv4Addr::LOCALHOST)]))
    }
    pub fn find(map: &Map<Address, Ipv4Addr>) -> bool {
        fill!(check(map.get(&Address([2; 20])).unwrap()));
        map.get(&Address([1; 20])).is_some()
    }
}

#[repr(C)]
pub struct ValState {
    validators: Map<Address, Ipv4Addr>,
    rest: [u64; 9],
}
#[repr(C)]
pub struct ReadVal<'a> {
    pub lock: &'a Lock<ValState>,
    pub home: &'a Address,
    pub site: &'a [u64; 3],
}

/// Model of node #115 0x4fc1c60 (1,736 B).
#[inline(never)]
pub fn r_4fc1c60(read: ReadVal<'_>) -> Option<Ipv4Addr> {
    let lock = read.lock;
    let home = read.home;
    let site = *read.site;
    timed_l(lock, &site, |state| {
        let home = *home;
        lookup::index(&state.validators, home).copied()
    })
}

#[repr(C)]
pub struct Owner {
    pub opaque: [AtomicU64; 0x169],
    pub pool: rayon_core::ThreadPool,
}
#[repr(C)]
pub struct RecFlag {
    pub head: [u8; 0xb9a],
    pub flag: bool,
}
#[repr(C)]
pub struct EngineFlag {
    pub opaque: [u64; 0x8a],
    pub record: &'static RecFlag,
    pub tail: [u64; 3],
}
#[repr(C)]
pub struct ReadFlag<'a> {
    pub lock: &'a CLock<EngineFlag>,
    pub owner: &'a Owner,
    pub site: &'a [u64; 3],
}

/// Model of node #115 0x4fc2f30 (1,373 B).
#[inline(never)]
pub fn r_4fc2f30(r: ReadFlag<'_>) -> bool {
    let lock = r.lock;
    let owner = r.owner;
    let site = *r.site;
    timed_c(lock, &site, |g| owner.pool.install(move || g.record.flag))
}

#[inline(never)]
pub fn run() {
    let mut ring = VecDeque::new();
    ring.push_back((Address(black_box([0; 20])), Ipv4Addr::LOCALHOST));
    let lock = Lock {
        prefix: [0; 5],
        tracking: None,
        rest: [0; 174],
        sample: black_box(false),
        enabled: black_box(false),
        inner: RwLock::new(ValState {
            validators: black_box(Map::Ring(ring)),
            rest: [0; 9],
        }),
    };
    let other = black_box(other::tree());
    lookup::bulk(&black_box([0; 4]));
    other::others(&mut BTreeMap::new(), &Address(black_box([0; 20])));
    black_box((
        r_4fc1c60(ReadVal {
            lock: &lock,
            home: &Address(black_box([0; 20])),
            site: &[0; 3],
        }),
        other::find(&other),
    ));
    black_box(r_4fc2f30 as *const ());
}
