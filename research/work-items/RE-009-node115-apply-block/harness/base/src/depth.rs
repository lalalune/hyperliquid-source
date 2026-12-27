//! Depth of the block scopes entered on this thread.
use std::cell::Cell;

thread_local! {
    static DEPTH: Cell<u64> = const { Cell::new(0) };
}

/// Number of active block scopes on the current thread.
pub fn block_execution_depth() -> u64 {
    DEPTH.get()
}

pub mod scope {
    use super::DEPTH;
    use std::marker::PhantomData;

    /// Dropped on the thread that entered it.
    pub struct BlockScope(PhantomData<*mut ()>);

    impl BlockScope {
        pub fn enter() -> Self {
            DEPTH.set(DEPTH.get().saturating_add(1));
            Self(PhantomData)
        }
    }

    impl Drop for BlockScope {
        fn drop(&mut self) {
            DEPTH.set(DEPTH.get().saturating_sub(1));
        }
    }
}
