//! Offline vendored dependency carrier (parking_lot) for RE-012 Batch 5. MIT.
pub use parking_lot;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rwlock_smoke() {
        let lock = parking_lot::RwLock::new(7u32);
        assert_eq!(*lock.read(), 7);
    }
}
