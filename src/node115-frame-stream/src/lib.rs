//! An owned, offline, one-frame harness for the selected node #115 policy.
//!
//! This is not the original async future or a socket implementation. The caller
//! supplies byte fragments and signals EOF explicitly; native scheduling,
//! wall-clock timing, error payloads and allocator ABI remain outside this interface.

use node115_lz4_decode::{decode, DecodeError};
use node115_tcp_frame_plan::{admit, decode_header, next_chunk, Plan, CHUNK_BYTES};

/// One exact read. The exclusive body offset identifies the same timer
/// across partial reads and a fresh timer for each subsequent chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deadline {
    Header,
    Body { end: u64 },
}

impl Deadline {
    pub fn seconds(self) -> u64 {
        match self {
            Self::Header => 40,
            Self::Body { .. } => 20,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    OverLimit,
    EarlyEof,
    Timeout(Deadline),
    Decode(DecodeError),
    Allocation,
    AlreadyTerminal,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Status {
    Pending,
    Complete(Vec<u8>),
    Failed(FrameError),
}

/// Number of supplied bytes consumed, and the outcome after consuming them.
#[derive(Debug, PartialEq, Eq)]
pub struct Outcome {
    pub consumed: usize,
    pub status: Status,
}

/// Per-frame increments at the input LZ4 reporter, before timing sampling.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DecodeCounts {
    pub decoded_bytes: u64,
    /// Includes the four-byte capacity, excludes the five-byte TCP header.
    pub encoded_bytes: u64,
    pub operations: u64,
}

/// Ordered call arguments from the reader. Timing and native formatting are omitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadEvent {
    Progress {
        completed: u64,
        total: u64,
    },
    /// Includes attempts that fail inside the LZ4 adapter.
    DecodeStart {
        encoded_bytes: u64,
        maximum: u64,
    },
    /// The successful input reporter receives the actual decoded length.
    Decoded(DecodeCounts),
}

enum State {
    Header { bytes: [u8; 5], used: usize },
    Body { plan: Plan, bytes: Vec<u8> },
    Terminal,
}

/// One frame only. Once complete or failed, create another reader for the
/// next frame. This explicit local policy does not claim native connection reuse.
pub struct FrameReader {
    maximum: u64,
    time_header: bool,
    state: State,
    requested: u64,
    counts: DecodeCounts,
}

impl FrameReader {
    pub fn new(maximum: u64) -> Self {
        Self {
            maximum,
            time_header: false,
            requested: 0,
            counts: DecodeCounts::default(),
            state: State::Header {
                bytes: [0; 5],
                used: 0,
            },
        }
    }

    /// Enable the optional header deadline for timer-aware polls.
    pub fn with_header_timer(maximum: u64) -> Self {
        Self {
            time_header: true,
            ..Self::new(maximum)
        }
    }

    /// Supply all currently readable bytes followed by socket Pending.
    /// The callback returns true for an elapsed timer. A ready read wins
    /// before the timer is checked, including when it starts a new chunk.
    /// Plain feed calls assume that all timers remain pending.
    pub fn feed_with_timer(
        &mut self,
        input: &[u8],
        elapsed: impl FnOnce(Deadline) -> bool,
    ) -> Outcome {
        let mut outcome = self.feed(input);
        if outcome.status != Status::Pending {
            return outcome;
        }
        let deadline = match self.state {
            State::Header { .. } if self.time_header => Deadline::Header,
            State::Body { .. } => Deadline::Body {
                end: self.requested - 5,
            },
            _ => return outcome,
        };
        if elapsed(deadline) {
            self.state = State::Terminal;
            outcome.status = Status::Failed(FrameError::Timeout(deadline));
        }
        outcome
    }

    /// Total wire bytes requested for this frame, including unfinished reads.
    /// The first feed (even empty) or EOF represents the first header poll.
    /// An admitted body starts immediately, including at a fragment boundary.
    pub fn requested_bytes(&self) -> u64 {
        self.requested
    }

    /// Snapshot retained across terminal calls, independent of requested bytes.
    pub fn decode_counts(&self) -> DecodeCounts {
        self.counts
    }

    /// Supply bytes without implying EOF. An empty slice is a no-progress event.
    /// Bytes following a complete frame are left unconsumed for the caller.
    pub fn feed(&mut self, input: &[u8]) -> Outcome {
        self.feed_with_progress(input, |_, _| {})
    }

    /// Report cumulative completed body bytes and announced body length at
    /// each native progress print, before starting another read or decoding.
    pub fn feed_with_progress(
        &mut self,
        input: &[u8],
        mut report: impl FnMut(u64, u64),
    ) -> Outcome {
        self.feed_with_events(input, |event| {
            if let ReadEvent::Progress { completed, total } = event {
                report(completed, total);
            }
        })
    }

    /// Like feed, with synchronous observations in reader call order.
    pub fn feed_with_events(
        &mut self,
        input: &[u8],
        mut observe: impl FnMut(ReadEvent),
    ) -> Outcome {
        let mut consumed = 0;
        loop {
            match &mut self.state {
                State::Terminal => {
                    return Outcome {
                        consumed,
                        status: Status::Failed(FrameError::AlreadyTerminal),
                    }
                }
                State::Header { bytes, used } => {
                    self.requested = 5;
                    let take = (5 - *used).min(input.len() - consumed);
                    bytes[*used..*used + take].copy_from_slice(&input[consumed..consumed + take]);
                    *used += take;
                    consumed += take;
                    if *used < 5 {
                        return Outcome {
                            consumed,
                            status: Status::Pending,
                        };
                    }
                    let plan = match admit(decode_header(bytes), self.maximum) {
                        Ok(plan) => plan,
                        Err(_) => {
                            self.state = State::Terminal;
                            return Outcome {
                                consumed,
                                status: Status::Failed(FrameError::OverLimit),
                            };
                        }
                    };
                    let mut body = Vec::new();
                    if body.try_reserve_exact(plan.payload_len as usize).is_err() {
                        self.state = State::Terminal;
                        return Outcome {
                            consumed,
                            status: Status::Failed(FrameError::Allocation),
                        };
                    }
                    self.state = State::Body { plan, bytes: body };
                }
                State::Body { plan, bytes } => {
                    let filled = bytes.len() as u64;
                    // The end stays fixed across partial completions. Only a
                    // completed exact read can start another timed operation.
                    if self.requested == 5 + filled {
                        if let Some((_, end)) = next_chunk(plan.payload_len, filled) {
                            self.requested = 5 + end;
                        }
                    }
                    let remaining = (self.requested - 5 - filled) as usize;
                    if remaining != 0 {
                        let take = remaining.min(input.len() - consumed);
                        bytes.extend_from_slice(&input[consumed..consumed + take]);
                        consumed += take;
                        if take < remaining {
                            return Outcome {
                                consumed,
                                status: Status::Pending,
                            };
                        }
                        // RPC 0x5ab555d and listener 0x2b79856 compare the
                        // cumulative count, including a short final read.
                        let completed = bytes.len() as u64;
                        if completed >= CHUNK_BYTES {
                            observe(ReadEvent::Progress {
                                completed,
                                total: plan.payload_len.into(),
                            });
                        }
                    } else {
                        let transformed = if plan.decompress_after_read {
                            observe(ReadEvent::DecodeStart {
                                encoded_bytes: bytes.len() as u64,
                                maximum: self.maximum,
                            });
                            decode(bytes, self.maximum)
                                .inspect(|decoded| {
                                    self.counts = DecodeCounts {
                                        decoded_bytes: decoded.len() as u64,
                                        encoded_bytes: bytes.len() as u64,
                                        operations: 1,
                                    };
                                    observe(ReadEvent::Decoded(self.counts));
                                })
                                .map_err(FrameError::Decode)
                        } else {
                            Ok(std::mem::take(bytes))
                        };
                        self.state = State::Terminal;
                        return Outcome {
                            consumed,
                            status: match transformed {
                                Ok(frame) => Status::Complete(frame),
                                Err(error) => Status::Failed(error),
                            },
                        };
                    }
                }
            }
        }
    }

    /// Signal end of input. Pending frames fail and become terminal.
    pub fn eof(&mut self) -> Outcome {
        let error = if matches!(self.state, State::Terminal) {
            FrameError::AlreadyTerminal
        } else {
            self.requested = self.requested.max(5);
            self.state = State::Terminal;
            FrameError::EarlyEof
        };
        Outcome {
            consumed: 0,
            status: Status::Failed(error),
        }
    }
}
