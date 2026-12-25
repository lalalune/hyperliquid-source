//! Fresh frame read deadlines. See RE-012-node115-part-transport-17-proof.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadTimer {
    /// The reader's timer byte, independent of the wire compression flag.
    Header(u8),
    /// One newly issued interval from next_chunk, including a short tail.
    PayloadChunk,
}

/// Signed seconds and normalized subsecond nanoseconds from a monotonic clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockSample {
    pub seconds: i64,
    pub nanos: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeadlineOverflow;

impl ReadTimer {
    /// Plan a fresh deadline, excluding the separate elapsed-time measurement.
    /// Supply successful clock samples with nanos < 1_000_000_000. Keep the
    /// resulting deadline across pending polls. None means a timer bypass.
    /// The native fallback samples again. Its panic becomes an explicit error.
    pub fn deadline(
        self,
        mut now: impl FnMut() -> ClockSample,
    ) -> Result<Option<ClockSample>, DeadlineOverflow> {
        let delay = match self {
            Self::Header(0) => return Ok(None),
            Self::Header(_) => 40,
            Self::PayloadChunk => 20,
        };
        let first = now();
        if let Some(seconds) = first.seconds.checked_add(delay) {
            return Ok(Some(ClockSample { seconds, ..first }));
        }
        let fresh = now();
        let seconds = fresh
            .seconds
            .checked_add(946_080_000)
            .ok_or(DeadlineOverflow)?;
        Ok(Some(ClockSample { seconds, ..fresh }))
    }
}
