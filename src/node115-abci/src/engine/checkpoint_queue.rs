//! Producer-side words for the #115 compact checkpoint handoff at 0x5a6db30.
use super::{CheckpointHandoff, LinkedCheckpoint};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

/// Logical words of the two objects reached through task +0x30 and +0x28.
/// The caller supplies their initial state, the push operation and exclusive
/// access to the wake slot. This projection has no receiver or storage.
pub struct CheckpointQueueWords {
    /// +0x10 in the object at task +0x30.
    pub auxiliary: AtomicU64,
    /// +0x1c0 in the object at task +0x28.
    pub guard: AtomicU64,
    /// +0x110 in the same object as the guard.
    pub notification: AtomicU64,
}

impl LinkedCheckpoint {
    /// Continue the stable-height handoff through one successful push and
    /// its notification, or stop at the observed rejection/failure boundary.
    /// The push callback represents normal return from 0x581a4f0. On
    /// CounterOverflow the words describe entry to the native abort path.
    /// A callback that unwinds leaves completed word updates in place.
    pub fn handoff_to(
        &self,
        task_flag: u8,
        queue: &CheckpointQueueWords,
        push: impl FnOnce([u8; 40]),
        wake_slot: &mut Option<impl FnOnce()>,
    ) -> CheckpointHandoff {
        let outcome = self.prepare_handoff(task_flag);
        let CheckpointHandoff::Queue(record) = outcome else {
            return outcome;
        };
        // 0x5a6dc04..3b. Recheck the observed word on each failed CAS.
        queue.auxiliary.fetch_add(1, SeqCst);
        if let Err(word) = queue.guard.fetch_update(SeqCst, SeqCst, |word| {
            if word & 1 == 0 {
                word.checked_add(2)
            } else {
                None
            }
        }) {
            if word & 1 != 0 {
                queue.auxiliary.fetch_sub(1, SeqCst);
                return CheckpointHandoff::Retain;
            }
            return CheckpointHandoff::CounterOverflow;
        }

        push(record);
        // 0x5a6dc60..9e. Only a previous zero takes the callback, and
        // the exchange also runs when there is no callback.
        if queue.notification.fetch_or(2, SeqCst) == 0 {
            let wake = wake_slot.take();
            queue.notification.swap(0, SeqCst);
            if let Some(wake) = wake {
                wake();
            }
        }
        outcome
    }
}
