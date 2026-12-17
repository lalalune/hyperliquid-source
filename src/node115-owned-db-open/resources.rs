//! Ownership of handles retained by one #115 RocksDB options record.
//! Field declaration order sets drop order. The Rust layout is build-specific.
extern crate alloc;
use alloc::sync::Arc;

/// A present block configuration need not carry a cache. The primary and
/// block caches may share one allocation, including across DB copies.
pub struct RetainedOptions<E, C> {
    pub environment: Option<Arc<E>>,
    pub primary_cache: Option<Arc<C>>,
    pub block: Option<Option<Arc<C>>>,
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::sync::Mutex;
    use std::vec::Vec;

    struct Trace<'a>(&'a Mutex<Vec<u8>>, u8);

    impl Drop for Trace<'_> {
        fn drop(&mut self) {
            self.0.lock().unwrap().push(self.1);
        }
    }

    #[test]
    fn nested_cache_is_last_even_though_its_field_is_first_in_memory() {
        let events = Mutex::new(Vec::new());
        for env in [false, true] {
            for primary in [false, true] {
                for block in [None, Some(false), Some(true)] {
                    let new = |id| Arc::new(Trace(&events, id));
                    let record = RetainedOptions {
                        environment: env.then(|| new(16)),
                        primary_cache: primary.then(|| new(24)),
                        block: block.map(|present| present.then(|| new(8))),
                    };
                    drop(record);
                    let expected: Vec<_> = [
                        env.then_some(16),
                        primary.then_some(24),
                        (block == Some(true)).then_some(8),
                    ]
                    .into_iter()
                    .flatten()
                    .collect();
                    assert_eq!(*events.lock().unwrap(), expected);
                    events.lock().unwrap().clear();
                }
            }
        }
    }

    #[test]
    fn cache_alias_survives_until_external_owner_releases() {
        let events = Mutex::new(Vec::new());
        let cache = Arc::new(Trace(&events, 8));
        let record = RetainedOptions {
            environment: Some(Arc::new(Trace(&events, 16))),
            primary_cache: Some(Arc::clone(&cache)),
            block: Some(Some(Arc::clone(&cache))),
        };
        drop(record);
        assert_eq!(*events.lock().unwrap(), [16]);
        assert_eq!(Arc::strong_count(&cache), 1);
        drop(cache);
        assert_eq!(*events.lock().unwrap(), [16, 8]);
    }
}
