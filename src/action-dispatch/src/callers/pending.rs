//! Logical pending rows on the normal return of 0x3becda0.
//! Action referents stay borrowed until their stream row is consumed.
pub mod cutoff;
use super::{CallerState, Receipt, StreamAction, StreamReply, WrappedAction, WrappedResult};
use crate::selection::{Admission, DispatchError, HandlerCall, HandlerContext, HandlerResult};
use action_wire::{replay::BlockClock, Address};
use cutoff::{before, Bucket, Key};
use std::collections::BTreeMap;

#[derive(Debug, Default)]
pub struct PendingQueue<'a> {
    buckets: Vec<Bucket<StreamAction<'a>>>,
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
                pending.bucket_mut(due).push(StreamAction {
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

impl<'a> PendingQueue<'a> {
    pub fn buckets(&self) -> &[Bucket<StreamAction<'a>>] {
        &self.buckets
    }

    fn bucket_mut(&mut self, due: BlockClock) -> &mut Vec<StreamAction<'a>> {
        let due = Key(due.date, due.seconds, due.nanos);
        let index = before(&self.buckets, &due);
        if self.buckets.get(index).is_none_or(|b| b.due != due) {
            self.buckets.insert(
                index,
                Bucket {
                    due,
                    rows: Vec::new(),
                },
            );
        }
        &mut self.buckets[index].rows
    }

    /// 0x3bed8a0, contiguous sorted buckets. Complete accounting for
    /// all extracted rows before the stream adapter sees the first row.
    pub fn extract_before(&mut self, clock: BlockClock) -> Vec<StreamAction<'a>> {
        let end = before(&self.buckets, &Key(clock.date, clock.seconds, clock.nanos));
        let rows: Vec<_> = self
            .buckets
            .drain(..end)
            .flat_map(|bucket| bucket.rows)
            .collect();
        self.total = self.total.saturating_sub(rows.len() as u64);
        for row in &rows {
            if let std::collections::btree_map::Entry::Occupied(mut count) =
                self.counts.entry(row.user)
            {
                if *count.get() < 2 {
                    count.remove();
                } else {
                    *count.get_mut() -= 1;
                }
            }
        }
        rows
    }
}

impl CallerState {
    /// 0x2d237ad -> 0x3bed8a0 -> adapter 0x231bf90 -> 0x27048a0.
    pub fn dispatch_pending<'a, R>(
        &mut self,
        pending: &mut PendingQueue<'a>,
        gate: &mut Admission<'_>,
        context: HandlerContext,
        lookup: impl FnMut(u64, &[u8]) -> Result<usize, DispatchError>,
        continuation: impl FnMut(HandlerCall<'a>) -> R,
    ) -> Vec<Receipt<'a, StreamReply<R>>> {
        let rows = pending.extract_before(self.clock);
        let mut output = Vec::with_capacity(rows.len());
        self.append_handled(rows, &mut output, gate, context, lookup, continuation);
        output
    }
}
