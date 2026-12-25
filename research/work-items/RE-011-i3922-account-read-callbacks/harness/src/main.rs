// MIT. Balance, storage slot and nonce reads under the shared EVM state lock (node #115
// 0x2a3e430, 0x2a39b80 and 0x2a47710). Opaque spans have no inferred contents.
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use alloy_primitives::{Address, B256, U256};
use parking_lot::RwLock;
pub use sampler::{nanos, overlap_of, DbError, Tracking};
use std::{
    sync::LazyLock,
    time::Instant,
};
static REPORT: LazyLock<[u64; 3]> = LazyLock::new(|| std::hint::black_box([0; 3]));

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
pub struct Chain { prefix: [u8;0x1c78], state: sampler::State, table: Table }
pub struct Table { result: Result<Option<Account>,DbError> }
pub struct Account { balance:U256, nonce:u64, code_hash:B256 }
#[inline(never)]
fn lookup(table: &Table, address: &Address) -> Result<Option<Account>,DbError> {
    std::hint::black_box(address);
    assert!(address[0] != 255);
    let t = std::hint::black_box(table);
    std::hint::black_box(match &t.result {
        Ok(None) => Ok(None),
        Ok(Some(a)) => Ok(Some(Account {code_hash:a.code_hash, balance:a.balance, nonce:a.nonce})),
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
fn inspect<T>(
    g: parking_lot::RwLockReadGuard<'_, State>,
    lock: &Lock,
    read: impl FnOnce(&State) -> T,
) -> (T, Option<f64>) {
    let Some(t) = &lock.tracking else {
        let h = read(&g);
        return (h, None);
    };
    let enter = nanos(t);
    let h = read(&g);
    let overlap = overlap_of(t, enter);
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
    address: &'a Address,
    site: &'a [u64; 3],
}
/// `match` with an explicit drop: the error is discarded and reads as an absent account.
#[inline(always)]
fn account(chain: &Chain, address: Address) -> Option<Account> {
    match lookup(&chain.table, &address) {
        Ok(a) => a,
        Err(e) => {
            drop(e);
            None
        }
    }
}
#[inline(never)]
pub fn transaction_count(c: Capture<'_>) -> u64 {
    let Capture { lock, address, site } = c;
    let site = *site;
    timed_read(lock, &site, |g| nonce(lookup(&g.chain.table, &{ *address })))
}
/// Kept as in RE-011-i3922-transaction-count-read; `account` gives a 1,635-byte body here.
#[inline(always)]
fn nonce(result: Result<Option<Account>, DbError>) -> u64 {
    let a = match result {
        Ok(a) => a,
        Err(e) => {
            drop(e);
            None
        }
    };
    a.map_or(0, |a| a.nonce)
}
/// The target writes through the first argument and does not return it, so this is an explicit
/// output reference and not a by-value return (see variants.py).
#[inline(never)]
pub fn balance(out: &mut U256, c: Capture<'_>) {
    let Capture { lock, address, site } = c;
    let site = *site;
    *out = timed_read(lock, &site, |g| {
        account(&g.chain, *address).map(|a| a.balance).unwrap_or_default()
    });
}
/// Storage selector: tag 0 holds 32 big-endian bytes at +1, tag 1 holds limbs at +8.
#[derive(Clone, Copy)]
pub enum Slot {
    Hash(B256),
    Number(U256),
}
impl Slot {
    #[inline(always)]
    fn as_b256(&self) -> B256 {
        match self {
            Slot::Hash(h) => *h,
            Slot::Number(n) => B256::from(*n),
        }
    }
}
#[repr(C)]
pub struct StorageCapture<'a> {
    lock: &'a Lock,
    address: &'a Address,
    slot: &'a Slot,
    site: &'a [u64; 3],
}
#[inline(never)]
pub fn storage(out: &mut B256, c: StorageCapture<'_>) {
    let StorageCapture { lock, address, slot, site } = c;
    let site = *site;
    *out = timed_read(lock, &site, |g| {
        // The address is copied before the selector is decoded, as in the target.
        let value = sampler::storage(&g.chain.state, &{ *address }, &slot.as_b256().into()).unwrap_or_default();
        B256::new(value.to_be_bytes())
    });
}
fn main() {
    std::hint::black_box(transaction_count as fn(Capture) -> u64);
    std::hint::black_box(balance as fn(&mut U256, Capture));
    std::hint::black_box(storage as fn(&mut B256, StorageCapture));
}

#[cfg(test)]
mod tests;
