//! #115 consensus RPC transaction store wrapper at 0x4fbbdc0.
//! The caller supplies the lock, mutation, and post-release sampling operation.
use std::{ops::DerefMut, sync::Arc, time::Instant};

#[inline(always)]
fn mutate<G: DerefMut>(mut guard: G, change: impl FnOnce(&mut G::Target)) {
    change(&mut guard);
}

#[inline(always)]
pub(crate) fn timed<G: DerefMut>(
    lock: impl FnOnce() -> G,
    change: impl FnOnce(&mut G::Target),
    sample_flag: &u8,
    sample: impl FnOnce(usize) -> bool,
) {
    let start = Instant::now();
    let guard = lock();
    let acquired = Instant::now();
    let _wait = acquired - start;
    mutate(guard, change);
    let _held = Instant::now() - acquired;
    if *sample_flag == 1 {
        let _ = sample(50);
    }
}

pub trait TransactionStore<V> {
    #[track_caller]
    fn insert(&mut self, key: [u8; 32], value: Arc<V>);
}

/// Transfer one owned transaction reference under the lock. The key is copied
/// after acquisition. Both elapsed times and the sampler's result are discarded.
#[inline(always)]
pub fn store_transaction<G: DerefMut, V>(
    lock: impl FnOnce() -> G,
    key: &[u8; 32],
    value: Arc<V>,
    sample_flag: &u8,
    sample: impl FnOnce(usize) -> bool,
) where
    G::Target: TransactionStore<V>,
{
    timed(
        lock,
        move |data| data.insert(*key, value),
        sample_flag,
        sample,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::RefCell,
        panic::{catch_unwind, AssertUnwindSafe},
    };

    #[derive(Default)]
    struct Sink(Option<([u8; 32], Arc<u32>)>, bool);

    impl TransactionStore<u32> for Sink {
        fn insert(&mut self, key: [u8; 32], value: Arc<u32>) {
            assert!(self.0.is_none());
            assert!(!self.1, "mutation failed");
            self.0 = Some((key, value));
        }
    }

    #[test]
    fn sample_after_release_only_for_one() {
        let key = std::array::from_fn(|i| (i * 7) as u8);
        let value = Arc::new(17);
        for flag in 0..=u8::MAX {
            let store = RefCell::new(Sink::default());
            let mut observed = None;
            store_transaction(
                || store.borrow_mut(),
                &key,
                value.clone(),
                &flag,
                |n| {
                    observed = Some(n);
                    assert!(store.borrow_mut().0.is_some());
                    true
                },
            );
            assert_eq!(observed, (flag == 1).then_some(50));
            let (copied, owned) = store.into_inner().0.unwrap();
            assert_eq!(copied, key);
            assert!(Arc::ptr_eq(&owned, &value));
            assert_eq!(Arc::strong_count(&value), 2);
        }
        assert_eq!(Arc::strong_count(&value), 1);
    }

    #[test]
    fn unwind_before_and_during_insert_releases_one_owner() {
        let value = Arc::new(5);
        for before in [true, false] {
            let store = RefCell::new(Sink(None, true));
            let mut sampled = false;
            let result = catch_unwind(AssertUnwindSafe(|| {
                store_transaction(
                    || {
                        assert!(!before, "lock failed");
                        store.borrow_mut()
                    },
                    &[0xff; 32],
                    value.clone(),
                    &1,
                    |_| {
                        sampled = true;
                        false
                    },
                );
            }));
            assert!(result.is_err());
            assert!(!sampled);
            assert!(store.borrow_mut().0.is_none());
            assert_eq!(Arc::strong_count(&value), 1);
        }
    }
}
