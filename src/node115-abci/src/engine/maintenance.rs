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
    /// Read STATIC_CONFIG's AwsName byte (+0x48), forcing initialization
    /// if needed. Return None when the external error handler owns this
    /// check itself, as in the standalone dispatcher comparison.
    fn archive_prune_aws_name(&self) -> Option<u8> {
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
        if let Err(error) = store.after_archive() {
            // SoloTestnet and SoloMainnet bypass only the warning. Keep
            // ownership through the lookup so unwinding also drops the error.
            if !matches!(store.archive_prune_aws_name(), Some(19 | 20)) {
                store.after_archive_failed(error);
            }
        }
    } else if let Err(error) = store.prune_lowest(PRUNE_KEEP_EVM_CHECKPOINTS) {
        store.prune_failed(&error);
    }
}
