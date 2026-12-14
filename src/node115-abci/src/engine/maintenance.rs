//! EVM maintenance task at node #115 0x4d98c40..0x4d98f80.
//! The external calls are boundaries. In particular the purpose of the
//! success-only lazy initializer and the post-archive call is still unknown.
use std::sync::Arc;

use super::PRUNE_KEEP_EVM_CHECKPOINTS;

/// Operations outside the dispatcher FDE. The archive owns its result until
/// after the success hook. The post-archive operation runs on either outcome.
pub trait EvmMaintenance {
    type Archive;
    type Error;

    fn archive_previous_utc_day(&self) -> Result<Self::Archive, Self::Error>;
    fn archive_ready(&self);
    fn archive_failed(&self, error: &Self::Error);
    fn after_archive(&self) -> Result<(), Self::Error>;
    fn after_archive_failed(&self, error: Self::Error);
    fn prune_lowest(&self, keep: usize) -> Result<(), Self::Error>;
    fn prune_failed(&self, error: &Self::Error);
}

/// Consume the task's shared reference on normal return and during unwinding.
#[inline(always)]
pub fn dispatch_evm_maintenance<M: EvmMaintenance>(task: (Arc<M>, bool)) {
    run(&*task.0, task.1);
}

#[inline(always)]
fn run<M: EvmMaintenance>(store: &M, daily: bool) {
    if daily {
        match store.archive_previous_utc_day() {
            Ok(_archive) => store.archive_ready(),
            Err(error) => store.archive_failed(&error),
        }
        if let Err(error) = store.after_archive() {
            store.after_archive_failed(error);
        }
    } else if let Err(error) = store.prune_lowest(PRUNE_KEEP_EVM_CHECKPOINTS) {
        store.prune_failed(&error);
    }
}
