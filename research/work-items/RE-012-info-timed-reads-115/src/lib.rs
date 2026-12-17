//! RE-012 #3921. Static comparison probe only. External Rust edges are unresolved.
//! State and context fields model observed offsets, not the enclosing types.
use std::collections::{BTreeMap, VecDeque};
use std::time::Instant;
// Same ownership alternatives as RE-012-info-query-cleanup-115.
type Entries<K, V> = Result<VecDeque<(K, V)>, BTreeMap<K, V>>;
pub struct Annotation {
    pub text: String,
    pub extra: Option<String>,
    pub tags: Vec<String>,
}
const _: () = {
    assert!(std::mem::size_of::<(String, Annotation)>() == 96);
    assert!(std::mem::size_of::<(u64, Annotation)>() == 80);
    assert!(std::mem::offset_of!(Context, cutoff) == 0x118);
    assert!(std::mem::offset_of!(Context, start) == 0x120);
    assert!(std::mem::offset_of!(Context, enabled) == 0x6a0);
    assert!(std::mem::offset_of!(Snapshot, state) == 0x450);
};
type Label = [u64; 3];
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct Context {
    prefix: [u8; 40],
    stats: [u8; 240],
    cutoff: std::sync::atomic::AtomicU64,
    start: Option<Instant>,
    middle: [u8; 0x570],
    enabled: bool,
    lock: parking_lot::RwLock<Snapshot>,
    flag: bool,
}
#[repr(C)]
pub struct Snapshot {
    data: [u8; 0x450],
    state: std::cell::UnsafeCell<usize>,
    trailer: [u8; 24],
}
const _: () = {
    assert!(std::mem::offset_of!(Context, lock) == 0x6a8);
    assert!(std::mem::offset_of!(Context, flag) == 0xb20);
};
extern "Rust" {
    fn sample_one_in(n: usize) -> bool;
    fn sample(stats: &[u8; 240], key: Label, duration: f64);
}
fn seconds(t: f64) -> f64 {
    if t.is_finite() {
        t
    } else {
        0.
    }
}
fn nanos(t: &Instant) -> u64 {
    t.elapsed().as_nanos().try_into().unwrap_or(u64::MAX)
}
#[inline(always)]
fn timed<T>(c: &Context, run: impl FnOnce(&Snapshot) -> T) -> (f64, f64, T) {
    let flag = c.flag;
    let wait = Instant::now();
    let guard = c.lock.read();
    let held = Instant::now();
    let waiting = seconds(held.duration_since(wait).as_secs_f64());
    let result = run_locked(guard, run);
    let duration = seconds(held.elapsed().as_secs_f64());
    finish(c, flag, (waiting, duration, result))
}
fn finish<T>(c: &Context, flag: bool, result: T) -> T {
    if flag && c.enabled {
        unsafe {
            let _ = sample_one_in(50);
        }
    }
    result
}
use std::sync::LazyLock;
#[repr(C)]
pub struct Config([u64; 9], u8);
extern "Rust" {
    static CONFIG: LazyLock<Config>;
    fn init_log() -> [u64; 3];
}
static LOG: LazyLock<[u64; 3]> = LazyLock::new(|| unsafe { init_log() });

fn run_locked<T>(
    guard: parking_lot::RwLockReadGuard<Snapshot>,
    run: impl FnOnce(&Snapshot) -> T,
) -> T {
    run(&guard)
}
// Keep readers as local direct calls. The forwarding bodies stand outside
// the comparison and do not implement the registry.
macro_rules! arm {
    ($entry:ident,$reader:ident,$external:ident,$key:ty,$value:ty) => {
        extern "Rust" {
            fn $external(state: usize) -> Entries<$key, $value>;
        }
        #[inline(never)]
        unsafe fn $reader(state: usize) -> Entries<$key, $value> {
            $external(state)
        }
        /// # Safety
        /// Requires the matching external reader, sampler and globals. The lock
        /// must protect a valid reader input and the label must outlive the call.
        #[no_mangle]
        pub unsafe fn $entry(c: &Context, key: &Label) -> Entries<$key, $value> {
            let (wait, held, (value, measurement)) = timed(c, |snapshot| {
                if let Some(base) = &c.start {
                    let start = nanos(base);
                    let value = $reader(*snapshot.state.get());
                    let cutoff = c.cutoff.load(std::sync::atomic::Ordering::SeqCst);
                    let delay = if cutoff == 0 {
                        None
                    } else {
                        let elapsed = nanos(base).saturating_sub(start.max(cutoff));
                        Some(elapsed as f64 / 1e9)
                    };
                    (value, delay)
                } else {
                    ($reader(*snapshot.state.get()), None)
                }
            });
            if c.start.is_some() {
                if let Some(time) = measurement {
                    sample(&c.stats, *key, time)
                }
            }
            if wait + held > 3.0 && matches!(CONFIG.1, 14 | 15 | 19 | 20 | 21 | 22 | 32) {
                LazyLock::force(&LOG);
            }
            value
        }
    };
}
arm!(categories, read_categories, category_input, String, String);
arm!(perp_notes, read_perp, perp_input, String, Annotation);
arm!(token_notes, read_token, token_input, u64, Annotation);
