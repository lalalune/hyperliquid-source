//! Owned logical payload receive after a complete five-byte header.
//! Host events model readiness; this is not a native async or socket ABI.
use node115_tcp_frame_plan::{Header, Plan, admit, next_chunk};

#[derive(Debug, PartialEq, Eq)]
pub enum InitError {
    OverLimit,
    Allocation,
}

/// Inputs are supplied by the host; Pending and Timeout are not native raw tags.
#[derive(Debug, PartialEq, Eq)]
pub enum Event<'a, E> {
    Pending,
    Bytes(&'a [u8]),
    Error(E),
    Timeout,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome<E> {
    Pending,
    Progress,
    Complete {
        payload: Vec<u8>,
        decompress_after_read: bool,
    },
    Eof,
    Error(E),
    Timeout,
    InvalidHostInput,
    Finished,
}

pub struct Receiver {
    plan: Plan,
    maximum: u64,
    buffer: Option<Vec<u8>>,
    outer_completed: u64,
    chunk_end: u64,
    chunk_filled: u64,
    waiting: bool,
}

impl Receiver {
    /// The supplied header must already be read. Allocation failures are host
    /// errors; no native allocator or cancellation behavior is claimed.
    pub fn new(header: Header, maximum: u64) -> Result<Self, InitError> {
        let plan = admit(header, maximum).map_err(|_| InitError::OverLimit)?;
        let len = plan.payload_len as usize;
        let mut buffer = Vec::new();
        buffer
            .try_reserve_exact(len)
            .map_err(|_| InitError::Allocation)?;
        buffer.resize(len, 0);
        let chunk_end = next_chunk(plan.payload_len, 0).map_or(0, |(_, end)| end);
        Ok(Self {
            plan,
            maximum,
            buffer: Some(buffer),
            outer_completed: 0,
            chunk_end,
            chunk_filled: 0,
            waiting: false,
        })
    }

    pub fn outer_completed(&self) -> u64 {
        self.outer_completed
    }
    pub fn chunk_filled(&self) -> u64 {
        self.chunk_filled
    }
    pub fn chunk_remaining(&self) -> u64 {
        self.chunk_end - self.outer_completed - self.chunk_filled
    }
    pub fn is_live(&self) -> bool {
        self.buffer.is_some()
    }

    /// Process one host event. Bytes must fit the current requested chunk.
    /// Nonempty partial progress remains within that chunk; only a completed
    /// chunk advances the outer counter. Terminal failures discard the buffer.
    pub fn step<E>(&mut self, event: Event<'_, E>) -> Outcome<E> {
        if self.buffer.is_none() {
            return Outcome::Finished;
        }
        if self.outer_completed == u64::from(self.plan.payload_len) {
            return Outcome::Complete {
                payload: self.buffer.take().unwrap(),
                decompress_after_read: self.plan.decompress_after_read,
            };
        }
        match event {
            Event::Pending => {
                self.waiting = true;
                Outcome::Pending
            }
            Event::Timeout => {
                self.buffer.take();
                if self.waiting {
                    Outcome::Timeout
                } else {
                    Outcome::InvalidHostInput
                }
            }
            Event::Error(error) => {
                self.buffer.take();
                Outcome::Error(error)
            }
            Event::Bytes(bytes) => {
                self.waiting = false;
                if bytes.is_empty() {
                    self.buffer.take();
                    return Outcome::Eof;
                }
                if bytes.len() as u64 > self.chunk_remaining() {
                    self.buffer.take();
                    return Outcome::InvalidHostInput;
                }
                let start = (self.outer_completed + self.chunk_filled) as usize;
                self.buffer.as_mut().unwrap()[start..start + bytes.len()].copy_from_slice(bytes);
                self.chunk_filled += bytes.len() as u64;
                if self.chunk_remaining() == 0 {
                    self.outer_completed = self.chunk_end;
                    self.chunk_filled = 0;
                    if self.outer_completed == u64::from(self.plan.payload_len) {
                        return Outcome::Complete {
                            payload: self.buffer.take().unwrap(),
                            decompress_after_read: self.plan.decompress_after_read,
                        };
                    }
                    self.chunk_end = next_chunk(self.plan.payload_len, self.outer_completed)
                        .unwrap()
                        .1;
                }
                Outcome::Progress
            }
        }
    }
}

/// Logical reporting points shared by the RPC and listener frame readers.
/// Counts exclude the five-byte header. Timing and formatting belong to the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Report {
    Progress { read: u64, total: u64 },
    Decoded { decoded: usize, wire: usize },
}

impl Receiver {
    /// Like step, with the post-read operations of the frame poll included.
    /// Pass node115_lz4_decode::decode as the decoder. The original admission
    /// limit also bounds the decoded capacity. A decode error consumes the
    /// frame. Complete always contains final bytes with no transform pending.
    pub fn step_frame<E, D>(
        &mut self,
        event: Event<'_, E>,
        decode: impl FnOnce(&[u8], u64) -> Result<Vec<u8>, D>,
        mut report: impl FnMut(Report),
    ) -> Result<Outcome<E>, D> {
        let before = self.outer_completed;
        let outcome = self.step(event);
        if self.outer_completed != before
            && self.outer_completed >= node115_tcp_frame_plan::CHUNK_BYTES
        {
            report(Report::Progress {
                read: self.outer_completed,
                total: u64::from(self.plan.payload_len),
            });
        }
        match outcome {
            Outcome::Complete {
                payload,
                decompress_after_read: true,
            } => {
                let decoded = decode(&payload, self.maximum)?;
                report(Report::Decoded {
                    decoded: decoded.len(),
                    wire: payload.len(),
                });
                Ok(Outcome::Complete {
                    payload: decoded,
                    decompress_after_read: false,
                })
            }
            other => Ok(other),
        }
    }
}

impl Receiver {
    /// Complete one receive event with the codec timing handoff shared by
    /// the RPC and listener polls. The clock supplies time since an arbitrary
    /// fixed origin. Only a successful compressed decode reads it twice.
    /// The recorder receives actual decoded length, wire length and seconds.
    pub fn step_frame_timed<E, D>(
        &mut self,
        event: Event<'_, E>,
        decode: impl FnOnce(&[u8], u64) -> Result<Vec<u8>, D>,
        mut now: impl FnMut() -> std::time::Duration,
        mut progress: impl FnMut(u64, u64),
        record: impl FnOnce(usize, usize, f64),
    ) -> Result<Outcome<E>, D> {
        self.step_frame(
            event,
            |wire, maximum| {
                let start = now();
                let decoded = decode(wire, maximum)?;
                let elapsed = now().saturating_sub(start);
                record(decoded.len(), wire.len(), elapsed.as_secs_f64());
                Ok(decoded)
            },
            |report| {
                if let Report::Progress { read, total } = report {
                    progress(read, total);
                }
            },
        )
    }
}

impl Receiver {
    /// Poll one raw payload chunk. Use this from the first poll with the same
    /// attempted-byte counter throughout. Mixing in step events bypasses accounting.
    /// The reader receives the remaining request length and supplies a borrowed
    /// fragment. Poll the host deadline only when the reader suspends.
    /// Progress here means the whole chunk finished and another is needed.
    pub fn poll_chunk<'a, E>(
        &mut self,
        attempted: &std::sync::atomic::AtomicU64,
        mut read: impl FnMut(usize) -> std::task::Poll<Result<&'a [u8], E>>,
        deadline: impl FnOnce() -> std::task::Poll<()>,
    ) -> Outcome<E> {
        use std::task::Poll;

        if !self.is_live() || self.chunk_remaining() == 0 {
            return self.step(Event::Bytes(&[]));
        }
        if !self.waiting && self.chunk_filled == 0 {
            attempted.fetch_add(self.chunk_remaining(), std::sync::atomic::Ordering::Relaxed);
        }
        loop {
            match read(self.chunk_remaining() as usize) {
                Poll::Ready(Ok(bytes)) => match self.step(Event::Bytes(bytes)) {
                    Outcome::Progress if self.chunk_filled != 0 => continue,
                    outcome => return outcome,
                },
                Poll::Ready(Err(error)) => return self.step(Event::Error(error)),
                Poll::Pending => {
                    let pending = self.step(Event::Pending);
                    return match deadline() {
                        Poll::Pending => pending,
                        Poll::Ready(()) => self.step(Event::Timeout),
                    };
                }
            }
        }
    }
}
