#![forbid(unsafe_code)]
use rocksdb::Cache;

/// The first overflow check is gated by the presence of an override.
/// Keep the intermediate MiB default distinct from the byte conversion.
#[inline(always)]
pub fn capacity(gib: Option<usize>) -> usize {
    let overflow = gib.is_some_and(|n| n >> 54 != 0);
    let mib = gib.map(|n| n << 10).unwrap_or(2048);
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


#[cfg(test)]
mod tests {
    use super::capacity;

    #[test]
    fn default_and_explicit_gib_capacities() {
        assert_eq!(capacity(None), 2usize * 1024 * 1024 * 1024);
        assert_eq!(capacity(Some(0)), 0);
        assert_eq!(capacity(Some(4)), 4usize * 1024 * 1024 * 1024);
    }

    #[test]
    fn overflow_gib_saturates_to_usize_max() {
        assert_eq!(capacity(Some(1usize << 54)), usize::MAX);
        assert_eq!(capacity(Some(usize::MAX)), usize::MAX);
    }
}
