//! Offline projection of the selected #115 completed reader-to-decoder handoff.
#![forbid(unsafe_code)]

pub mod attachments;
pub mod conversion;
pub mod first_block;
mod gate;
pub mod retained_batch;
pub use gate::{ReceiveOrder, ReceivedRounds};

pub use node115_checkpoint_clock_text::CheckpointClockText as ReplicaClockText;
pub use node115_client_block_success::{
    AdmittedTimestamp, FrameError as PayloadError, ReplayError, ReplayPayload,
};
pub use node115_lz4_decode::DecodeError as CompressionError;
pub use node115_tcp_stream_frame_lz4::FrameError;

use node115_client_block_success::{decode_replay_payload_prefix, replay_parent_projection};
use node115_lz4_decode::decode;
use node115_tcp_stream_frame_lz4::{Limits, read_frame};
use std::cmp::Ordering;

/// Selected initial producer value for both decoded capacity and reader charge.
pub const REPLAY_LIMIT: u64 = 10_000_000;

/// Bytes from the completed read, with the reader's already selected mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletedPayload<'a> {
    Plain(&'a [u8]),
    SizePrefixedLz4(&'a [u8]),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedPrefix<E = ReplayError> {
    pub result: Result<ReplayPayload, E>,
    /// The input span's length at the replay decoder, after any transform.
    pub decoder_input_len: usize,
    pub consumed: usize,
    pub charged: u64,
}

/// Outcome of comparing a completed replay Block with the startup pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayBlockCheck {
    DecodeFailed,
    Tx,
    Match { successor: u64 },
    Mismatch { observed: [u64; 2] },
}

/// Decoded local-state fields before the optional startup hardfork rewrite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalStartupState {
    pub height: u64,
    pub context_round: u64,
    pub hardfork_version: u64,
    pub hardfork_round: u64,
    pub scheduled_freeze_height: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StaleFreezeHeight {
    pub target: u64,
    pub restored: u64,
}

/// Header values staged by the selected replay-to-replica converter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplicaHeaderValues {
    pub time: AdmittedTimestamp,
    pub proposer: [u8; 20],
    pub round: u64,
    pub parent_round: u64,
    /// Version and round from the selected parent certificate, in wire order.
    pub hardfork: [u64; 2],
}

impl DecodedPrefix {
    /// Project the header of an ordinary converted Block for archive comparison.
    /// `conversion_cutoff` is the third argument supplied by the replay worker.
    /// The caller selects the ordinary conversion path before using this result.
    pub fn project_replica_header(&self, conversion_cutoff: u64) -> Option<ReplicaHeaderValues> {
        let ReplayPayload::Block { block, .. } = self.result.as_ref().ok()? else {
            return None;
        };
        let parent = replay_parent_projection(&block.header.parent);
        Some(ReplicaHeaderValues {
            time: block.header.timestamp,
            proposer: block.header.address,
            round: parent.successor,
            parent_round: conversion_cutoff,
            hardfork: parent.comparison_words,
        })
    }

    /// Render the decoded Block's clock with the native replica spelling.
    /// Returns no text when the prefix does not contain a renderable Block.
    pub fn render_replica_time(&self) -> Option<ReplicaClockText> {
        let ReplayPayload::Block { block, .. } = self.result.as_ref().ok()? else {
            return None;
        };
        let time = block.header.timestamp;
        node115_checkpoint_clock_text::render_checkpoint_clock(
            time.packed_date,
            time.second_of_day,
            time.nanoseconds,
        )
    }

    /// Compare with the state sampled by the selected local startup path.
    /// This models the word selection on normal continuation, without applying
    /// the rewrite's other state changes or running its helpers.
    pub fn check_local_startup(
        &self,
        state: LocalStartupState,
    ) -> Result<ReplayBlockCheck, StaleFreezeHeight> {
        let original = [state.hardfork_version, state.hardfork_round];
        let expected = match state.scheduled_freeze_height {
            None => original,
            Some(target) => match target.cmp(&state.height) {
                Ordering::Less => {
                    return Err(StaleFreezeHeight {
                        target,
                        restored: state.height,
                    });
                }
                Ordering::Equal => [
                    state.hardfork_version.saturating_add(1),
                    state.context_round,
                ],
                Ordering::Greater => original,
            },
        };
        Ok(self.check_block_identity(expected))
    }

    /// Use the caller-supplied startup pair in the observed comparison order.
    /// The successor is available only on the matching Block continuation.
    pub fn check_block_identity(&self, expected: [u64; 2]) -> ReplayBlockCheck {
        let payload = match &self.result {
            Ok(payload) => payload,
            Err(_) => return ReplayBlockCheck::DecodeFailed,
        };
        let ReplayPayload::Block { block, .. } = payload else {
            return ReplayBlockCheck::Tx;
        };
        let projection = replay_parent_projection(&block.header.parent);
        if projection.comparison_words == expected {
            ReplayBlockCheck::Match {
                successor: projection.successor,
            }
        } else {
            ReplayBlockCheck::Mismatch {
                observed: projection.comparison_words,
            }
        }
    }
}

/// Decode the completed payload using the selected initial producer's limit.
/// The result retains the consumed count on inner decoder errors. Compression
/// failure returns before starting the replay decoder.
pub fn decode_completed_payload(
    payload: CompletedPayload<'_>,
) -> Result<DecodedPrefix, CompressionError> {
    with_plain_bytes(payload, decode_plain_payload)
}

/// Keep the replay decoder's error category, including InvalidBytesLength
/// for a short Tx body. Use decode_completed_payload for structural shortfall
/// counts instead. Both paths start a fresh budget after decompression.
pub fn diagnose_completed_payload(
    payload: CompletedPayload<'_>,
) -> Result<DecodedPrefix<PayloadError>, CompressionError> {
    with_plain_bytes(payload, |input| {
        let mut remaining = input;
        let mut charged = 0;
        let result = node115_client_block_success::decode_replay_frame(
            &mut remaining,
            REPLAY_LIMIT,
            &mut charged,
        );
        DecodedPrefix {
            result,
            decoder_input_len: input.len(),
            consumed: input.len() - remaining.len(),
            charged,
        }
    })
}

fn with_plain_bytes<T>(
    payload: CompletedPayload<'_>,
    read: impl FnOnce(&[u8]) -> T,
) -> Result<T, CompressionError> {
    match payload {
        CompletedPayload::Plain(bytes) => Ok(read(bytes)),
        CompletedPayload::SizePrefixedLz4(bytes) => Ok(read(&decode(bytes, REPLAY_LIMIT)?)),
    }
}

fn decode_plain_payload(input: &[u8]) -> DecodedPrefix {
    let decoded = decode_replay_payload_prefix(input, REPLAY_LIMIT);
    DecodedPrefix {
        result: decoded.result,
        decoder_input_len: input.len(),
        consumed: input.len() - decoded.remaining.len(),
        charged: decoded.charged,
    }
}

/// One complete frame from the saved replay byte stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FramedReplay {
    pub was_compressed: bool,
    /// Bytes consumed from the original stream, including the frame header.
    pub frame_bytes_consumed: usize,
    /// Decoder outcome within the frame's selected plain or decoded payload.
    pub prefix: DecodedPrefix,
}

/// Read and decode one frame from offline capture bytes.
///
/// The slice advances by the framed reader's consumption. Clean end-of-input
/// returns `None`. The outer result describes the framing or decompression
/// stage. The inner prefix keeps the payload decoder's own consumption and
/// result, which can differ from the full frame's consumption.
pub fn decode_framed_replay(input: &mut &[u8]) -> Result<Option<FramedReplay>, FrameError> {
    let before = input.len();
    let limits = Limits {
        frame_payload: REPLAY_LIMIT,
        decoded_capacity: REPLAY_LIMIT,
    };
    Ok(read_frame(input, limits)?.map(|frame| FramedReplay {
        was_compressed: frame.was_compressed,
        frame_bytes_consumed: before - input.len(),
        prefix: decode_plain_payload(&frame.payload),
    }))
}
