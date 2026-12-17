#![forbid(unsafe_code)]
use rocksdb::Cache;

/// The first overflow check is gated by the presence of an override.
/// Keep the intermediate MiB default distinct from the byte conversion.
#[inline(always)]
pub fn capacity(gib: Option<usize>) -> usize {
    let overflow = gib.is_some_and(|n| n >> 54 != 0);
    let mib = gib.map(|n| n << 10).unwrap_or(16384);
    let mib = if overflow {
        std::hint::cold_path();
        usize::MAX
    } else {
        mib
    };
    mib.saturating_mul(1 << 20)
}

pub fn cache(gib: Option<usize>) -> Cache {
    Cache::new_lru_cache(capacity(gib))
}
