//! RE-009, #115. The apply callers use the same TLS slot at FS-0x640.
//! Only the contribution from the reconstructed block paths is modeled.
use std::cell::Cell;
use std::marker::PhantomData;

thread_local! {
    pub(super) static DEPTH: Cell<u64> = const { Cell::new(0) };
}

/// Number of active, non-mode-2 block scopes on the current thread.
pub fn block_execution_depth() -> u64 {
    DEPTH.get()
}

// A scope must be dropped on the thread that entered it.
pub(super) struct BlockScope(PhantomData<*mut ()>);

impl BlockScope {
    pub(super) fn enter(mode: u32) -> Option<Self> {
        if mode == 2 {
            return None;
        }
        DEPTH.set(DEPTH.get().saturating_add(1));
        Some(Self(PhantomData))
    }
}

impl Drop for BlockScope {
    fn drop(&mut self) {
        DEPTH.set(DEPTH.get().saturating_sub(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_operation_saturates_independently() {
        DEPTH.set(u64::MAX);
        let scope = BlockScope::enter(1);
        assert_eq!(block_execution_depth(), u64::MAX);
        drop(scope);
        assert_eq!(block_execution_depth(), u64::MAX - 1);
        let scope = BlockScope::enter(0);
        DEPTH.set(0);
        drop(scope);
        assert_eq!(block_execution_depth(), 0);
    }
}
