//! Logical pending rows on the normal return of 0x3becda0.
//! Action referents stay borrowed until their stream row is consumed.
use super::{CallerState, StreamAction, WrappedAction, WrappedResult};
use crate::selection::{Admission, DispatchError, HandlerCall, HandlerContext, HandlerResult};
use action_wire::{replay::BlockClock, Address};
use std::collections::BTreeMap;

#[derive(Debug, Default)]
pub struct PendingQueue<'a> {
    pub buckets: BTreeMap<(i32, u32, u32), Vec<StreamAction<'a>>>,
    pub counts: BTreeMap<Address, u64>,
    pub total: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct QueuedReply {
    pub metadata: [u8; 16],
    pub due: BlockClock,
}

impl QueuedReply {
    pub const TAG: u8 = 13;
}

#[derive(Debug)]
pub enum WrappedReply<R> {
    Handled(HandlerResult<R>),
    Queued(QueuedReply),
}

impl CallerState {
    /// As wrapped_handled, completing the delayed path through 0x3bed7fe.
    /// The first metadata word is the exchange qword at +0x28.
    #[allow(clippy::too_many_arguments)]
    pub fn wrapped_queued<'a, R>(
        &mut self,
        pending: &mut PendingQueue<'a>,
        exchange_word: u64,
        request: WrappedAction<'a>,
        settings: [u8; 64],
        gate: &mut Admission<'_>,
        context: HandlerContext,
        update: impl FnOnce(Address, BlockClock) -> f64,
        lookup: impl FnOnce(u64, &[u8]) -> Result<usize, DispatchError>,
        continuation: impl FnOnce(HandlerCall<'a>) -> R,
    ) -> Result<WrappedReply<R>, DispatchError> {
        let result = self.wrapped_with_entry(
            request,
            settings,
            gate,
            context,
            update,
            lookup,
            continuation,
            |user| {
                pending.counts.entry(user).or_default();
            },
        )?;
        match result {
            WrappedResult::Handled(reply) => Ok(WrappedReply::Handled(reply)),
            WrappedResult::Deferred { input, due } => {
                let mut metadata = [0; 16];
                metadata[..8].copy_from_slice(&exchange_word.to_le_bytes());
                metadata[8..].copy_from_slice(&self.sequence.unwrap_or_default().to_le_bytes());
                let request = input.request;
                let [present, deadline] = request.words;
                pending
                    .buckets
                    .entry((due.date, due.seconds, due.nanos))
                    .or_default()
                    .push(StreamAction {
                        expires_after: (present != 0).then_some(deadline),
                        action: request.action,
                        metadata,
                        user: request.user,
                        conversion: request.flag,
                        context: None,
                    });
                let count = pending
                    .counts
                    .get_mut(&request.user)
                    .expect("positive delay created entry");
                *count = count.saturating_add(1);
                pending.total = pending.total.saturating_add(1);
                Ok(WrappedReply::Queued(QueuedReply { metadata, due }))
            }
        }
    }
}
