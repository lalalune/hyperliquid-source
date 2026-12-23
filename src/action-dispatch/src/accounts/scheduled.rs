//! Selected begin-block continuation for arm 18 (node #115, 0x2be22c0).
use super::AccountState;
use crate::schedule_cancel::{collect_due, reset_counts, Address, Moment};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destination {
    Perpetual(usize),
    Spot,
}

/// Arguments common to both book visitors at 0x2bf9c30 and 0x2bf9ce9.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cancellation {
    pub user: Address,
    pub reason: u8,
    pub remove_triggers: bool,
}

/// The index check at 0x2bf9b95 interrupted the walk. Earlier effects stand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MissingBook(pub u64);

impl AccountState {
    /// Enter after the caller's bucket gate. Supply the prior date marker and
    /// the +0x50 indices in exchange vector order, including duplicates.
    /// Each visit spans collection and application for one book. Across users
    /// this uses logical key order, suitable only for independent user effects.
    /// The caller owns marker publication and the rest of begin-block.
    pub fn expire_scheduled_cancels(
        &mut self,
        previous: Moment,
        now: Moment,
        dex_indices: &[u64],
        book_count: usize,
        mut visit: impl FnMut(Destination, Cancellation),
    ) -> Result<(), MissingBook> {
        let due = collect_due(&mut self.scheduled_cancels, now);
        for user in due {
            // Selector 2 at 0x2be23fb selects all perpetual books, then spot.
            let cancel = Cancellation {
                user,
                reason: 15,
                remove_triggers: false,
            };
            for &index in dex_indices {
                if index >= book_count as u64 {
                    return Err(MissingBook(index));
                }
                visit(Destination::Perpetual(index as usize), cancel);
            }
            visit(Destination::Spot, cancel);
        }
        if previous.fields().0 < now.fields().0 {
            reset_counts(&mut self.scheduled_cancels);
        }
        Ok(())
    }
}
