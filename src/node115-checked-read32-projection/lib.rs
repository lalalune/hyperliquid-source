#![no_std]
//! Safe logical projection of the Node 115 checked 32-byte read at 0x5821430.
//! This is not the original ABI, a decoder, or a whole-node implementation.

/// State fields observed by the selected leaf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReaderState {
    /// The native branch checks whether this low 32-bit mode equals 1.
    pub mode: u32,
    /// Abstract offset of the current input pointer.
    pub pointer_offset: u64,
    /// Number of readable bytes remaining at that pointer.
    pub remaining: u64,
    /// Mode-1 byte counter.
    pub count: u64,
    /// Mode-1 counter limit.
    pub limit: u64,
}

/// Only output fields written by the native leaf are represented.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadOutcome {
    pub state: ReaderState,
    /// Native output tag: 0 for success, 1 for either error route.
    pub tag: u8,
    /// Error byte at output +8; untouched on success.
    pub error_code: Option<u8>,
    /// Missing-byte count written at output +0x10 on a short-input return.
    pub additional: Option<u64>,
    /// The 32 bytes copied to output +1 on success.
    pub value: Option<[u8; 32]>,
}

/// Project the observed fixed-width read.
///
/// `readable` is the first 32 bytes at the state's current input pointer. The
/// bytes are ignored on the short-input and error routes. As in the evidence
/// packet, invalid pointers, aliasing, and faults are outside this model.
pub fn read32(state: ReaderState, readable: &[u8; 32]) -> ReadOutcome {
    read_with(state, || *readable)
}

/// Effect on one byte of the 40-byte caller result at 0x4e182e0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ByteEffect {
    Untouched,
    /// The caller stores this byte, but the leaf did not define its source.
    UnspecifiedCopy,
    Known(u8),
}

/// Project the wrapper onto an actual input slice. The returned offset is
/// relative to its start. A short slice needs no padding. Unspecified copies
/// describe machine stores only and must never supply wire data.
pub fn wrapped_read32(
    input: &[u8],
    mode: u32,
    count: u64,
    limit: u64,
) -> (ReaderState, [ByteEffect; 40]) {
    use ByteEffect::*;
    let state = ReaderState {
        mode,
        pointer_offset: 0,
        remaining: input.len() as u64,
        count,
        limit,
    };
    // read_with requests the array only after checking remaining.
    let result = read_with(state, || *input.first_chunk::<32>().unwrap());
    let mut out = [Untouched; 40];
    out[0] = Known(result.tag);
    if let Some(value) = result.value {
        out[1..33].copy_from_slice(&value.map(Known));
    } else if let Some(code) = result.error_code {
        out[8] = Known(code);
        out[9..].fill(UnspecifiedCopy);
        if let Some(missing) = result.additional {
            out[16..24].copy_from_slice(&missing.to_le_bytes().map(Known));
        }
    }
    (result.state, out)
}

fn read_with(mut state: ReaderState, load: impl FnOnce() -> [u8; 32]) -> ReadOutcome {
    if state.mode == 1 {
        let Some(next) = state.count.checked_add(32) else {
            return error(state, 2);
        };
        // The native function commits this update before checking the limit.
        state.count = next;
        if next > state.limit {
            return error(state, 2);
        }
    }

    if state.remaining < 32 {
        return ReadOutcome {
            state,
            tag: 1,
            error_code: Some(0),
            additional: Some(32 - state.remaining),
            value: None,
        };
    }

    let value = load();
    state.pointer_offset = state.pointer_offset.wrapping_add(32);
    state.remaining -= 32;
    ReadOutcome {
        state,
        tag: 0,
        error_code: None,
        additional: None,
        value: Some(value),
    }
}

fn error(state: ReaderState, code: u8) -> ReadOutcome {
    ReadOutcome {
        state,
        tag: 1,
        error_code: Some(code),
        additional: None,
        value: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(
        mode: u32,
        pointer_offset: u64,
        remaining: u64,
        count: u64,
        limit: u64,
    ) -> ReaderState {
        ReaderState {
            mode,
            pointer_offset,
            remaining,
            count,
            limit,
        }
    }

    fn bytes() -> [u8; 32] {
        core::array::from_fn(|i| i as u8)
    }

    #[test]
    fn mode_one_counter_overflow_returns_before_mutating_state() {
        let initial = state(1, 4, 32, u64::MAX - 31, u64::MAX);
        let result = read32(initial, &bytes());
        assert_eq!(result.state, initial);
        assert_eq!((result.tag, result.error_code), (1, Some(2)));
        assert_eq!(result.additional, None);
    }

    #[test]
    fn mode_one_limit_error_retains_incremented_counter() {
        let result = read32(state(1, 4, 32, 10, 41), &bytes());
        assert_eq!(result.state.count, 42);
        assert_eq!((result.tag, result.error_code), (1, Some(2)));
        assert_eq!(result.state.pointer_offset, 4);
    }

    #[test]
    fn mode_one_checks_counter_before_short_input() {
        let result = read32(state(1, 0, 7, 1, 33), &[0; 32]);
        assert_eq!(result.state.count, 33);
        assert_eq!((result.tag, result.error_code), (1, Some(0)));
        assert_eq!(result.additional, Some(25));
    }

    #[test]
    fn mode_zero_short_read_reports_missing_bytes_without_counting() {
        let initial = state(0, 8, 0, 99, 0);
        let result = read32(initial, &[0; 32]);
        assert_eq!(result.state, initial);
        assert_eq!((result.tag, result.error_code), (1, Some(0)));
        assert_eq!(result.additional, Some(32));
    }

    #[test]
    fn non_one_modes_skip_the_counter_gate() {
        let result = read32(state(2, 8, 32, u64::MAX, 0), &bytes());
        assert_eq!(result.tag, 0);
        assert_eq!(result.state.count, u64::MAX);
        assert_eq!(result.state.pointer_offset, 40);
    }

    #[test]
    fn successful_read_advances_state_and_copies_exactly_32_bytes() {
        let input = bytes();
        let result = read32(state(1, 100, 64, 5, 37), &input);
        assert_eq!(result.state, state(1, 132, 32, 37, 37));
        assert_eq!(result.tag, 0);
        assert_eq!(result.error_code, None);
        assert_eq!(result.additional, None);
        assert_eq!(result.value, Some(input));
    }

    #[test]
    fn limit_equality_is_allowed() {
        let result = read32(state(1, 0, 32, 9, 41), &bytes());
        assert_eq!(result.tag, 0);
        assert_eq!(result.state.count, 41);
    }

    #[test]
    fn empty_slice_distinguishes_missing_count_from_unspecified_error_bytes() {
        use ByteEffect::*;
        let (short, out) = wrapped_read32(&[], 1, 0, 32);
        assert_eq!(short, state(1, 0, 0, 32, 32));
        assert_eq!(out[0], Known(1));
        assert_eq!(out[1..8], [Untouched; 7]);
        assert_eq!(out[8], Known(0));
        assert_eq!(out[9..16], [UnspecifiedCopy; 7]);
        assert_eq!(out[16..24], 32_u64.to_le_bytes().map(Known));
        assert_eq!(out[24..], [UnspecifiedCopy; 16]);

        let (limited, out) = wrapped_read32(&[], 1, 0, 31);
        assert_eq!(limited.count, 32);
        assert_eq!(out[8], Known(2));
        assert_eq!(out[9..], [UnspecifiedCopy; 31]);
    }
}
