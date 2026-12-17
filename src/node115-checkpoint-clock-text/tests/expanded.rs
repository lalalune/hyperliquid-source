use node115_checkpoint_clock_text::{ClockWords, ExpandedClockStep, advance_expanded_checkpoint};

fn put(state: &mut [u8], offset: usize, value: u64) {
    state[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn write_clock(state: &mut [u8], at: usize, clock: ClockWords) {
    for (index, word) in [clock.date_word, clock.seconds, clock.nanos]
        .into_iter()
        .enumerate()
    {
        let offset = at + index * 4;
        state[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
    }
}

const EPOCH: ClockWords = ClockWords {
    date_word: (1970 << 13) | 0x1a,
    seconds: 0,
    nanos: 0,
};

#[test]
fn stale_input_is_still_mirrored_and_bucketed() {
    let current = ClockWords {
        seconds: 60,
        ..EPOCH
    };
    let incoming = ClockWords {
        seconds: 2,
        nanos: 999_999,
        ..EPOCH
    };
    for (old, expected, advanced) in [(1, 2, true), (2, 2, false), (3, 3, false)] {
        let mut state = [0xa4; 0x4e38];
        write_clock(&mut state, 0x60, current);
        put(&mut state, 0x28, u64::MAX);
        put(&mut state, 0x4d08, 1000);
        put(&mut state, 0x4d10, old);
        let mut after = state;
        put(&mut after, 0, 0);
        for offset in [0x30, 0x1978, 0x1a98] {
            put(&mut after, offset, 17);
        }
        put(&mut after, 0x1310, u64::MAX);
        write_clock(&mut after, 0x1318, incoming);
        put(&mut after, 0x4d10, expected);
        assert_eq!(
            advance_expanded_checkpoint(&mut state, incoming, 17),
            ExpandedClockStep::Bucket { advanced }
        );
        assert_eq!(state.as_slice(), after.as_slice());
    }
}

#[test]
fn guard_precedes_mirror_and_zero_divisor_follows_it() {
    let mut state = [0; 0x4e38];
    state[0x4520] = 3;
    put(&mut state, 0x4518, 1);
    write_clock(&mut state, 0x60, EPOCH);
    let incoming = ClockWords {
        seconds: 5,
        ..EPOCH
    };
    assert_eq!(
        advance_expanded_checkpoint(&mut state, incoming, 9),
        ExpandedClockStep::GuardExit
    );
    assert_eq!(
        &state[0x60..0x6c],
        &[(EPOCH.date_word).to_le_bytes(), 5u32.to_le_bytes(), [0; 4]].concat()
    );
    assert_eq!(&state[0x6c..0x70], &EPOCH.date_word.to_le_bytes());
    assert_eq!(&state[0x1310..0x1324], &[0; 20]);
    assert_eq!(state[0x28], 1);
    put(&mut state, 0x4518, 2);
    state[0x170a] = 3;
    assert_eq!(
        advance_expanded_checkpoint(&mut state, incoming, 10),
        ExpandedClockStep::ZeroDivisor
    );
    assert_eq!(state[0x1310], 2);
    assert_eq!(&state[0x1318..0x1324], &state[0x60..0x6c]);
}

#[test]
fn epoch_floor_leap_bias_and_wide_division() {
    for (year, ordinal, seconds, nanos, divisor, expected) in [
        (-400, 60, 0, 0, 1, 0),
        (1969, 365, 86399, 999_999_999, 1, 0),
        (1969, 365, 86399, 1_001_000_000, 1, 1),
        (1970, 1, 0, 999_999, 1, 0),
        (1970, 1, 0, 1_000_000, 1, 1),
        (1970, 50, 61367, 295_000_000, 1, 0xffff_ffff),
        (1970, 50, 61367, 296_000_000, 1, 0x1_0000_0000),
        (2000, 60, 0, 0, 1, 951_782_400_000),
        (2100, 60, 0, 0, 1, 4_107_542_400_000),
        (
            262142,
            365,
            86399,
            999_999_999,
            1 << 32,
            8_210_266_876_799_999 >> 32,
        ),
    ] {
        let incoming = ClockWords {
            date_word: ((year as i32 as u32) << 13) | ordinal << 4 | 15,
            seconds,
            nanos,
        };
        let mut state = [0; 0x4e38];
        put(&mut state, 0x4d08, divisor);
        assert_eq!(
            advance_expanded_checkpoint(&mut state, incoming, 0),
            ExpandedClockStep::Bucket {
                advanced: expected != 0
            }
        );
        assert_eq!(
            u64::from_le_bytes(state[0x4d10..0x4d18].try_into().unwrap()),
            expected,
            "{year}"
        );
    }
}
