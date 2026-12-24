//! Clean-room model of the #115 consensus read that finds the index of the home validator. MIT.
//! Only the measured read is matched; other bodies are stand-ins and names are inferred.
#![allow(dead_code)]
use parking_lot::{RwLock, RwLockReadGuard};
use std::{alloc::{GlobalAlloc, Layout}, collections::{BTreeMap, VecDeque}, hint::black_box, num::NonZeroUsize,
          sync::{atomic::{AtomicU64, Ordering}, LazyLock}, time::Instant};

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
macro_rules! fill { ($e:expr) => {{ seven!($e); seven!($e); seven!($e); seven!($e); seven!($e); seven!($e) }}; }
macro_rules! seven { ($e:expr) => {{ $e; $e; $e; $e; $e; $e; $e }}; }

/// Sampling and reporting.
pub mod sampler {
    use super::*;
    #[repr(C)]
    pub struct Mode { opaque: [u64; 9], tag: u8 }
    pub static MODE: LazyLock<Mode> = LazyLock::new(|| black_box(Mode { opaque: [0; 9], tag: 0 }));
    #[inline(never)]
    pub fn sample_one_in(divisor: NonZeroUsize) -> bool { black_box(divisor.get()) == 1 }
    #[inline(never)]
    pub fn record(samples: &[u64; 30], mut site: [u64; 3], overlap: f64) { black_box((samples, &mut site, overlap)); }
    pub fn enabled() -> bool { matches!(MODE.tag, 14 | 15 | 19 | 20 | 21 | 22 | 32) }
}
static REPORT: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([0; 3]));

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
pub mod map {
    use super::*;
    /// Ordered map: a sorted ring, or a tree.
    pub enum Map<K, V> { Ring(VecDeque<(K, V)>), Tree(BTreeMap<K, V>) }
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
/// One more call level. ThinLTO lowers its import limit per level, so `search_tree` stays a call.
pub mod lookup {
    use super::*;
    pub fn index(map: &Map<Address, u32>, home: Address) -> Option<&u32> { map.get(&home) }
    /// Keeps this module in its own codegen unit.
    pub fn bulk(x: &[u64; 4]) { fill!(check(&(x, x[1]))); fill!(check(&(x[2], x[3]))); fill!(check(&(x[0], x))); }
}
#[repr(C)]
pub struct Tracking { samples: [u64; 30], writer: AtomicU64, origin: Instant }
#[repr(C)]
pub struct State { validators: Map<Address, u32>, rest: [u64; 9] }
/// Reader-writer lock whose waits are measured.
#[repr(C)]
pub struct Lock { prefix: [u64; 5], tracking: Option<Tracking>, rest: [u64; 174], sample: bool, inner: RwLock<State>, enabled: bool }

#[inline(always)]
fn elapsed(start: Instant, end: Instant) -> f64 {
    let seconds = end.duration_since(start).as_secs_f64();
    if seconds.is_finite() { seconds } else { 0.0 }
}
#[inline(always)]
fn nanos(t: &Tracking) -> u64 { t.origin.elapsed().as_nanos().try_into().unwrap_or(u64::MAX) }
#[inline(always)]
fn inspect<T>(g: RwLockReadGuard<'_, State>, lock: &Lock, read: impl FnOnce(&State) -> T) -> (T, Option<f64>) {
    let Some(t) = &lock.tracking else {
        let value = read(&g);
        drop(g);
        return (value, None);
    };
    let enter = nanos(t);
    let value = read(&g);
    let writer = t.writer.load(Ordering::Relaxed);
    let overlap = if writer != 0 { Some(nanos(t).saturating_sub(enter.max(writer)) as f64 / 1e9) } else { None };
    drop(g);
    (value, overlap)
}
#[inline(always)]
fn timed_read<T>(lock: &Lock, site: &[u64; 3], read: impl FnOnce(&State) -> T) -> T {
    let site = *site;
    timed(lock, &site, read)
}
#[inline(always)]
fn timed<T>(lock: &Lock, site: &[u64; 3], read: impl FnOnce(&State) -> T) -> T {
    let allow = lock.enabled;
    let start = Instant::now();
    let g = lock.inner.read();
    let acquired = Instant::now();
    let wait = elapsed(start, acquired);
    let (value, overlap) = inspect(g, lock, read);
    let held = elapsed(acquired, Instant::now());
    if allow && lock.sample { let _ = sampler::sample_one_in(NonZeroUsize::new(50).unwrap()); }
    if let (Some(t), Some(o)) = (&lock.tracking, overlap) { sampler::record(&t.samples, *site, o); }
    if wait + held > 3.0 && sampler::enabled() { LazyLock::force(&REPORT); }
    value
}
/// Arguments of the read, as the outer scope passes them.
pub struct Read<'a> { lock: &'a Lock, home: &'a Address, site: &'a [u64; 3] }
#[inline(never)]
pub fn home_index(read: Read<'_>) -> u32 {
    let home = read.home;
    timed_read(read.lock, read.site, |state| {
        let home = *home;
        *lookup::index(&state.validators, home).expect("Home validator is inactive. May not have enough stake to be in active set.")
    })
}
/// More users of the map, so that its searches stay separate functions. They must not share a codegen unit with
/// `home_index`: their shorter call chain would bring `search_tree` into it.
pub mod other {
    use super::*;
    #[inline(never)]
    pub fn others(map: &mut BTreeMap<Address, u32>, key: &Address) {
        black_box(map.get(key));
        black_box(map.contains_key(key));
        black_box(map.remove(key));
        black_box(map.get_mut(key));
        black_box(map.range(*key..).next());
    }
    pub fn tree() -> Map<Address, u32> { Map::Tree(BTreeMap::from([(Address([1; 20]), 2)])) }
    pub fn find(map: &Map<Address, u32>) -> bool {
        fill!(check(map.get(&Address([2; 20])).unwrap()));
        map.get(&Address([1; 20])).is_some()
    }
}
#[inline(never)]
pub fn run() {
    let mut ring = VecDeque::new();
    ring.push_back((Address(black_box([0; 20])), 1));
    let lock = Lock { prefix: [0; 5], tracking: None, rest: [0; 174], sample: black_box(false), enabled: black_box(false),
        inner: RwLock::new(State { validators: black_box(Map::Ring(ring)), rest: [0; 9] }) };
    let other = black_box(other::tree());
    lookup::bulk(&black_box([0; 4]));
    other::others(&mut BTreeMap::new(), &Address(black_box([0; 20])));
    black_box((home_index(Read { lock: &lock, home: &Address(black_box([0; 20])), site: &[0; 3] }), other::find(&other)));
}
