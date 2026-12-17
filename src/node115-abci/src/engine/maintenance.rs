//! EVM maintenance task at node #115 0x4d98c40..0x4d98f80.
//! The daily follow-up is prune_evm_checkpoints_if_tarred (0x38c56f0).
//! Its error handler at 0x1564120 consults STATIC_CONFIG before warning.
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
    /// Prune tarred checkpoints even if creating yesterday's archive failed.
    fn after_archive(&self) -> Result<(), Self::Error>;
    /// Select the reader for STATIC_CONFIG's AwsName byte (+0x48).
    /// Only the reader may access or initialize the configuration.
    /// Return None when the external handler owns the lookup.
    #[inline(always)]
    fn archive_prune_name_reader() -> Option<fn(&Self) -> u8>
    where
        Self: Sized,
    {
        None
    }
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
        let reader = M::archive_prune_name_reader();
        if let Err(error) = store.after_archive() {
            match reader {
                Some(read_name) => warn_unless_solo(store, read_name, error),
                None => store.after_archive_failed(error),
            }
        }
    } else if let Err(error) = store.prune_lowest(PRUNE_KEEP_EVM_CHECKPOINTS) {
        store.prune_failed(&error);
    }
}

// Like 0x1564120, own the error before looking up the configuration.
// Unwinding through the lookup drops it before the dispatcher releases the task.
#[inline(never)]
fn warn_unless_solo<M: EvmMaintenance>(store: &M, read_name: fn(&M) -> u8, error: M::Error) {
    if !matches!(read_name(store), 19 | 20) {
        store.after_archive_failed(error);
    }
}
