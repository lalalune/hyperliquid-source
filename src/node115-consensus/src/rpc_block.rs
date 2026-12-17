//! #115 consensus RPC block store wrapper at 0x4fbb300.
use crate::rpc_store::timed;
use std::ops::DerefMut;

pub trait BlockStore<V> {
    #[track_caller]
    fn insert(&mut self, key: [u8; 32], value: V);
}

/// The allocation belongs to the caller of insert. The value inside it moves
/// into the mutation. Dropping the empty box precedes releasing the lock.
#[inline(always)]
pub fn store_block<G: DerefMut, V>(
    lock: impl FnOnce() -> G,
    key: &[u8; 32],
    value: Box<V>,
    sample_flag: &u8,
    sample: impl FnOnce(usize) -> bool,
) where
    G::Target: BlockStore<V>,
{
    timed(
        lock,
        move |data| data.insert(*key, *value),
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
        sync::Arc,
    };

    #[derive(Default)]
    struct Sink(Option<([u8; 32], Block)>, bool);

    struct Block(Arc<()>, [u64; 46]);

    impl BlockStore<Block> for Sink {
        fn insert(&mut self, key: [u8; 32], value: Block) {
            assert!(!self.1, "mutation failed");
            self.0 = Some((key, value));
        }
    }

    #[test]
    fn move_whole_block_before_sampling() {
        let owner = Arc::new(());
        let words = std::array::from_fn(|i| (i as u64).wrapping_mul(u64::MAX));
        let key = std::array::from_fn(|i| (255 - i) as u8);
        let value = Box::new(Block(owner.clone(), words));
        assert_eq!(size_of_val(&*value), 0x178);
        let store = RefCell::new(Sink::default());
        let mut sample = None;
        store_block(
            || store.borrow_mut(),
            &key,
            value,
            &1,
            |n| {
                assert!(store.borrow_mut().0.is_some());
                sample = Some(n);
                false
            },
        );
        assert_eq!(sample, Some(50));
        let (seen, block) = store.into_inner().0.unwrap();
        assert_eq!(seen, key);
        assert!(Arc::ptr_eq(&block.0, &owner));
        assert_eq!(block.1, words);
        drop(block);
        assert_eq!(Arc::strong_count(&owner), 1);
    }

    #[test]
    fn unwind_drops_owned_block_once_without_sampling() {
        let owner = Arc::new(());
        for before in [true, false] {
            let store = RefCell::new(Sink(None, true));
            let value = Box::new(Block(owner.clone(), [0; 46]));
            let mut sampled = false;
            let result = catch_unwind(AssertUnwindSafe(|| {
                store_block(
                    || {
                        assert!(!before, "lock failed");
                        store.borrow_mut()
                    },
                    &[0xff; 32],
                    value,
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
            assert_eq!(Arc::strong_count(&owner), 1);
        }
    }
}
