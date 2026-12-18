#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
// MIT. Account setting read callback layout probe. Opaque spans have no inferred contents.
use parking_lot::RwLock;
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        LazyLock,
    },
    time::Instant,
};
static REPORT: LazyLock<[u64; 3]> = LazyLock::new(|| std::hint::black_box([0; 3]));

#[repr(C)]
pub struct Tracking {
    samples: [u64; 30],
    writer: AtomicU64,
    origin: Instant,
}
#[repr(C)]
pub struct Lock {
    prefix: [u64; 5],
    tracking: Option<Tracking>,
    rest: [u64; 174],
    sample: bool,
    inner: RwLock<State>,
    enabled: bool,
}
#[repr(C)]
pub struct State {
    opaque: [u64; 138],
    chain: Box<Chain>,
    tail: [u64; 3],
}
#[repr(C)]
pub struct Chain { prefix: [u8;0x1c98], table: Table }
pub struct Table { result: Result<Option<Account>,DbError> }
#[repr(C)]
pub struct Account { hash:[u8;32], balance:[u64;4], nonce:u64 }
pub use sampler::DbError;
#[inline(never)]
fn lookup(table: &Table, address: &[u8;20]) -> Result<Option<Account>,DbError> {
    std::hint::black_box(address);
    assert!(address[0] != 255);
    let t = std::hint::black_box(table);
    std::hint::black_box(match &t.result {
        Ok(None) => Ok(None),
        Ok(Some(a)) => Ok(Some(Account {hash:a.hash, balance:a.balance, nonce:a.nonce})),
        Err(_) => Err(DbError::Backend(std::hint::black_box(String::new()))),
    })
}
#[inline(always)]
fn elapsed(start: Instant, end: Instant) -> f64 {
    let seconds = end.duration_since(start).as_secs_f64();
    if seconds.is_finite() {
        seconds
    } else {
        0.0
    }
}

#[inline(always)]
fn nanos(t: &Tracking) -> u64 {
    t.origin.elapsed().as_nanos().try_into().unwrap_or(u64::MAX)
}
#[inline(always)]
fn inspect<T>(
    g: parking_lot::RwLockReadGuard<'_, State>,
    lock: &Lock,
    read: impl FnOnce(&State) -> T,
) -> (T, Option<f64>) {
    let Some(t) = &lock.tracking else {
        let h = read(&g);
        drop(g);
        return (h, None);
    };
    let enter = nanos(t);
    let h = read(&g);
    let writer = t.writer.load(Ordering::Relaxed);
    let overlap = if writer != 0 {
        Some(nanos(t).saturating_sub(enter.max(writer)) as f64 / 1e9)
    } else {
        None
    };
    drop(g);
    (h, overlap)
}
#[inline(always)]
fn timed_read<T>(lock: &Lock, site: &[u64; 3], read: impl FnOnce(&State) -> T) -> T {
    let allow = lock.enabled;
    let start = Instant::now();
    let g = lock.inner.read();
    let acquired = Instant::now();
    let wait = elapsed(start, acquired);
    let (h, overlap) = inspect(g, lock, read);
    let held = elapsed(acquired, Instant::now());
    if allow && lock.sample {
        let _ = sampler::sample_one_in(std::num::NonZeroUsize::new(50).unwrap());
    }
    if let (Some(t), Some(o)) = (&lock.tracking, overlap) {
        sampler::record(&t.samples, *site, o);
    }
    if wait + held > 3.0 && sampler::enabled() {
        LazyLock::force(&REPORT);
    }
    h
}

#[repr(C)]
pub struct Capture<'a> {
    lock: &'a Lock,
    address: &'a [u8; 20],
    site: &'a [u64; 3],
}
#[inline(never)]
pub fn transaction_count(c: Capture<'_>) -> u64 {
    let Capture {
        lock,
        address,
        site,
    } = c;
    let site = *site;
    timed_read(lock, &site, |g| project(lookup(&g.chain.table, &{*address})))
}
fn main() {
    std::hint::black_box(transaction_count as fn(Capture) -> u64);
}



#[inline(always)]
fn project(result: Result<Option<Account>,DbError>)->u64 {
    let a = match result { Ok(a) => a, Err(e) => {drop(e); None} };
    a.map_or(0, |a| a.nonce)
}

#[cfg(test)]
mod tests;
