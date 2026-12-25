//! Offline vendored dependency carrier (parking_lot + rayon-core) for RE-012 Batch 4. MIT.
pub use parking_lot;
pub use rayon_core;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rwlock_and_pool_smoke() {
        let lock = parking_lot::RwLock::new(42u32);
        assert_eq!(*lock.read(), 42);
        let pool = rayon_core::ThreadPoolBuilder::new().num_threads(1).build().unwrap();
        assert_eq!(pool.install(|| *lock.read() + 1), 43);
    }
}
