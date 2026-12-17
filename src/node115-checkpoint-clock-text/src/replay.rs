//! Clock-field update from the selected node #115 replay begin path.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClockWords {
    pub date_word: u32,
    pub seconds: u32,
    pub nanos: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CheckpointClocks {
    /// Context time, at state +0x60.
    pub current: ClockWords,
    /// Context prev_time, at state +0x6c.
    pub previous: ClockWords,
}

impl CheckpointClocks {
    /// Apply the selected begin-path clock stores to an already decoded pair.
    /// Return whether this input replaced the current clock.
    pub fn advance_for_replay(&mut self, incoming: ClockWords) -> bool {
        let candidate = (incoming.date_word as i32, incoming.seconds, incoming.nanos);
        let current = (
            self.current.date_word as i32,
            self.current.seconds,
            self.current.nanos,
        );
        if candidate <= current {
            return false;
        }
        self.previous = self.current;
        self.current = incoming;
        true
    }
}

/// Stopping point in the expanded begin path. Earlier stores remain visible.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExpandedClockStep {
    /// Branch to 0x54845ff before copying the input.
    GuardExit,
    /// Stop before a native division with divisor zero.
    ZeroDivisor,
    Bucket {
        advanced: bool,
    },
}

impl ClockWords {
    fn replay_millis(self) -> u64 {
        let prior = i64::from((self.date_word as i32) >> 13) - 1;
        let ordinal = i64::from((self.date_word >> 4) & 511);
        let days = 365 * prior + prior.div_euclid(4) - prior.div_euclid(100)
            + prior.div_euclid(400)
            + ordinal
            - 719_163;
        let seconds = days * 86_400 + i64::from(self.seconds);
        (seconds * 1000 + i64::from(self.nanos / 1_000_000)).max(0) as u64
    }

    fn write(self, dst: &mut [u8]) {
        dst[..4].copy_from_slice(&self.date_word.to_le_bytes());
        dst[4..8].copy_from_slice(&self.seconds.to_le_bytes());
        dst[8..12].copy_from_slice(&self.nanos.to_le_bytes());
    }
}

/// Apply the expanded #115 begin prefix to an already admitted fixture.
/// Stops at the bucket decision, before any conditional downstream work.
pub fn advance_expanded_checkpoint(
    state: &mut [u8; 0x4e38],
    incoming: ClockWords,
    round: u64,
) -> ExpandedClockStep {
    let read = |offset: usize| u32::from_le_bytes(state[offset..offset + 4].try_into().unwrap());
    let mut clocks = CheckpointClocks {
        current: ClockWords {
            date_word: read(0x60),
            seconds: read(0x64),
            nanos: read(0x68),
        },
        previous: ClockWords {
            date_word: read(0x6c),
            seconds: read(0x70),
            nanos: read(0x74),
        },
    };
    if clocks.advance_for_replay(incoming) {
        clocks.previous.write(&mut state[0x6c..0x78]);
        clocks.current.write(&mut state[0x60..0x6c]);
    }
    let height = u64::from_le_bytes(state[0x28..0x30].try_into().unwrap()).saturating_add(1);
    state[0x28..0x30].copy_from_slice(&height.to_le_bytes());
    state[..8].fill(0);
    for offset in [0x30, 0x1978, 0x1a98] {
        state[offset..offset + 8].copy_from_slice(&round.to_le_bytes());
    }
    if state[0x4520] & 1 != 0 && state[0x4518..0x4520] == height.to_le_bytes() && state[0x170a] != 3
    {
        return ExpandedClockStep::GuardExit;
    }

    // This copy and the division use the input even when rotation was skipped.
    state[0x1310..0x1318].copy_from_slice(&height.to_le_bytes());
    incoming.write(&mut state[0x1318..0x1324]);
    let divisor = u64::from_le_bytes(state[0x4d08..0x4d10].try_into().unwrap());
    let Some(bucket) = incoming.replay_millis().checked_div(divisor) else {
        return ExpandedClockStep::ZeroDivisor;
    };
    let old = u64::from_le_bytes(state[0x4d10..0x4d18].try_into().unwrap());
    if bucket > old {
        state[0x4d10..0x4d18].copy_from_slice(&bucket.to_le_bytes());
    }
    ExpandedClockStep::Bucket {
        advanced: bucket > old,
    }
}
