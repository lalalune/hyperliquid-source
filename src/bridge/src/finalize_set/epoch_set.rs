//! The set type of the finalization vote and its two checks.

use super::SetFinalizationStore;

/// Epoch number. The alias keeps the derived comparison in field order, as in
/// the target, where the map comparison comes first.
pub type Epoch = u64;

/// A validator map followed by its epoch, 32 bytes in the native layout.
/// `0x392b930` compares the maps.
#[derive(Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct EpochSet<M> {
    pub validators: M,
    pub epoch: Epoch,
}

/// Passes the set through once the owner accepts its members.
pub fn checked<S: SetFinalizationStore>(
    set: EpochSet<S::Members>,
) -> Result<EpochSet<S::Members>, S::Error> {
    S::check(&set)?;
    Ok(set)
}

/// Requires the recorded set of the same epoch, members first.
pub fn require_recorded<S: SetFinalizationStore>(
    set: &EpochSet<S::Members>,
    history: &S::History,
) -> Result<(), S::Error> {
    let recorded = S::recorded_set(history, set.epoch)?;
    if *set == recorded {
        Ok(())
    } else {
        Err(S::set_mismatch())
    }
}
