#![forbid(unsafe_code)]
//! MIT. A layout probe of the three read closures. Opaque spans have no inferred contents.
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
pub struct Chain {
    prefix: [u64; 1851],
    height: u64,
    padding: [u64; 44],
    normal: Header,
    middle: [u64; 47],
    big: Header,
}

#[repr(C)]
pub struct Header {
    fee: Option<u64>,
    opaque: [u64; 67],
    limit: u64,
    used: u64,
}
impl Header {
    fn next(&self) -> u64 {
        match self.fee {
            Some(fee) => {
                let limit = self.limit;
                let used = self.used;
                sampler::base_fee(used, limit, fee, 8, 2).max(100_000_000)
            }
            None => 100_000_000,
        }
    }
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
fn timed_read(lock: &Lock, site: &[u64; 3], read: impl FnOnce(&State) -> u64) -> u64 {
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

#[inline(never)]
pub fn height(lock: &Lock, site: &[u64; 3]) -> u64 {
    timed_read(lock, site, |g| g.chain.height)
}
#[inline(never)]
pub fn gas_price(lock: &Lock, site: &[u64; 3]) -> u64 {
    timed_read(lock, site, |g| g.chain.normal.next())
}
#[inline(never)]
pub fn big_block_price(lock: &Lock, site: &[u64; 3]) -> u64 {
    timed_read(lock, site, |g| g.chain.big.next())
}
fn main() {
    std::hint::black_box([height, gas_price, big_block_price]);
}

#[cfg(test)]
mod tests;
