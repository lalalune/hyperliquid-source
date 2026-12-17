//! The Block continuation of #115's NV receiver at 0x5a87523.
//! The incoming block has passed the stream identity check. Its parent
//! is an inclusive bootstrap target, separate from its own round.

use super::{ClientBatchError, NvExecution, NvStream, NvStreamError, NvStreamIo};
use crate::{
    NodeError,
    gossip_rpc::wire::{Attachment, Block, Client, replay_retained_parent_link},
};
use node115_bootstrap_range::{FollowingChunk, Plan, after_consumed_chunk, plan};
use std::{ops::ControlFlow, sync::Mutex, time::Duration, vec::IntoIter};

/// Completed responses and the outer timer are distinguished at 0x5a8414c.
/// A transport or decoding failure travels separately as a NodeError.
pub enum BootstrapReply {
    Blocks(Vec<Client>),
    Rejected,
    Timeout(String),
}

/// The cold exit at 0x5a88d17 is separate from ordinary peer errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplaySpanExit {
    pub first: u64,
    pub target: u64,
}

/// The outcome of the original live Block. A received row can still be
/// waiting for a proof. Missing attachments do not prevent filling a gap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayOutcome {
    Old,
    MissingAttachment([u8; 32]),
    Received,
}

enum Phase {
    Query { first: u64, last: u64 },
    Drain { last: u64, rows: IntoIter<Client> },
    Live,
}

/// Hold the live row and borrow the stream until bootstrap has finished.
/// Dropping a suspended replay leaves previously accepted rows in place.
#[must_use]
pub struct NvReplay<'a> {
    stream: &'a mut NvStream,
    target: u64,
    live: Result<Box<Client>, ReplayOutcome>,
    phase: Phase,
}

impl NvStream {
    /// Prepare a decoded replay Block. A present owner, including an empty
    /// list, bypasses the transaction cache at 0x4fad729. An absent owner
    /// uses header order and stops on the first missing digest.
    pub fn replay_block(
        &mut self,
        block: Box<Block>,
        attachments: Option<Vec<Attachment>>,
        mut lookup: impl FnMut(&[u8; 32]) -> Option<Vec<u8>>,
    ) -> Result<NvReplay<'_>, ReplaySpanExit> {
        let target = replay_retained_parent_link(&block.header.parent).identity;
        let baseline = self.expected_parent();
        let live = if target < baseline {
            Err(ReplayOutcome::Old)
        } else {
            let rows = match attachments {
                Some(rows) => Ok(rows),
                None => block
                    .header
                    .hashes
                    .iter()
                    .map(|&hash| {
                        lookup(&hash)
                            .map(|bytes| Attachment { hash, bytes })
                            .ok_or(ReplayOutcome::MissingAttachment(hash))
                    })
                    .collect(),
            };
            rows.map(|attachments| {
                Box::new(Client {
                    block: *block,
                    attachments,
                })
            })
        };
        let phase = if target > baseline {
            let first = baseline.saturating_add(1);
            match plan(first, target) {
                Plan::Window { first, last } => Phase::Query { first, last },
                Plan::SpanExit => return Err(ReplaySpanExit { first, target }),
                Plan::ReversedContinuation => unreachable!("parent strictly above baseline"),
            }
        } else {
            Phase::Live
        };
        Ok(NvReplay {
            stream: self,
            target,
            live,
            phase,
        })
    }
}

impl NvReplay<'_> {
    pub(super) fn request(&self) -> Option<(u64, u64, Duration)> {
        match self.phase {
            Phase::Query { first, last } => Some((first, last, Duration::from_secs(300))),
            _ => None,
        }
    }

    /// Issue at most one request and return control after every successful
    /// bootstrap row (0x5a83ca1). The next step resumes at the saved cursor.
    /// A saturated last round can request MAX..=MAX again, even on empty
    /// responses. Returning the continuation keeps that case interruptible.
    pub fn step<P, E>(
        mut self,
        query: impl FnOnce(u64, u64, Duration) -> Result<BootstrapReply, NodeError>,
        execution: &Mutex<NvExecution<P>>,
        io: &mut impl NvStreamIo,
        verify: impl FnOnce(&[Client], u64, &NvExecution<P>) -> Result<(), ClientBatchError<E>>,
    ) -> Result<ControlFlow<ReplayOutcome, Self>, NvStreamError<E>> {
        use ControlFlow::{Break, Continue};
        use NvStreamError::Node;
        if let Some((first, last, timeout)) = self.request() {
            let rows = match query(first, last, timeout).map_err(Node)? {
                BootstrapReply::Blocks(rows) => rows,
                BootstrapReply::Rejected => {
                    return Err(Node(NodeError::QueryClientBlockRange { first, last }));
                }
                BootstrapReply::Timeout(reason) => {
                    return Err(Node(NodeError::Gossip(format!(
                        "bootstrap query timeout: {reason}"
                    ))));
                }
            };
            self.phase = Phase::Drain {
                last,
                rows: rows.into_iter(),
            };
        }
        if let Phase::Drain { last, rows } = &mut self.phase {
            if let Some(row) = rows.next() {
                self.stream.receive(row, execution, io, verify)?;
                return Ok(Continue(self));
            }
            // Advance from the request's inclusive end, even for sparse
            // replies. Only the terminal comparison uses the new baseline.
            match after_consumed_chunk(*last, self.target, self.stream.expected_parent()) {
                FollowingChunk::More { first, last } => {
                    self.phase = Phase::Query { first, last };
                    return Ok(Continue(self));
                }
                FollowingChunk::BaselineMismatch { observed, target } => {
                    return Err(Node(NodeError::Gossip(format!(
                        "bootstrap ended at round {observed} instead of {target}, is peer malicious?"
                    ))));
                }
                FollowingChunk::Complete => {}
            }
        }
        match self.live {
            Ok(row) => {
                self.stream.receive(*row, execution, io, verify)?;
                Ok(Break(ReplayOutcome::Received))
            }
            Err(skipped) => Ok(Break(skipped)),
        }
    }
}
