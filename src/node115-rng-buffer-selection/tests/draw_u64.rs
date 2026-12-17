//! #115 0x1562160..0x1562263. See RE-001-node115-part-foundation-11-proof.
use node115_rng_buffer_selection::{BudgetOverflow, EntropyOutcome, State, draw_u64};

fn initial(cursor: u64) -> State {
    let mut s = State::thread_rng([0; 32]);
    s.buffer = core::array::from_fn(|i| 0x8000_0000 + i as u32);
    s.cursor = cursor;
    s
}

#[test]
fn buffered_pairs_ignore_expired_budget_and_epoch() {
    for cursor in 0..63 {
        let mut state = initial(cursor);
        state.remaining = 0;
        let mut expected = state.clone();
        expected.cursor += 2;
        let word = draw_u64(&mut state, 1, || panic!("unexpected entropy"));
        assert_eq!(word, Ok(0x8000_0001_8000_0000 + cursor * 0x1_0000_0001));
        assert_eq!(state, expected);
    }
}

#[test]
fn split_and_empty_pairs_on_both_call_edges() {
    // First two output words of #115 refill vector v00.
    for (cursor, next, word) in [
        (63, 1, 0x6a9a_f49b_8000_003f),
        (64, 2, 0x53f9_5507_6a9a_f49b),
        (u64::MAX, 2, 0x53f9_5507_6a9a_f49b),
    ] {
        for (remaining, epoch, reseed, success) in [
            (1, 0, false, false),
            (1, u64::MAX, false, false),
            (1, 1, true, true),
            (0, 0, true, false),
            (-1, 1, true, false),
        ] {
            let mut state = initial(cursor);
            state.remaining = remaining;
            if success {
                state.key_state.fill(0xff);
            }
            let mut called = false;
            let result = draw_u64(&mut state, epoch, || {
                called = true;
                if success {
                    EntropyOutcome::Seed([0; 32])
                } else {
                    EntropyOutcome::Unavailable
                }
            });
            assert_eq!(called, reseed);
            assert_eq!(result, Ok(word));
            assert_eq!(state.cursor, next);
            assert_eq!(state.remaining, if reseed { 65280 } else { -255 });
            assert_eq!(state.observed_epoch, if reseed { epoch } else { 0 });
            assert_eq!(state.key_state[32], 4);
        }
    }
}

#[test]
fn overflow_does_not_consume_the_pending_low_half() {
    for cursor in [63, 64] {
        for success in [false, true] {
            let mut state = initial(cursor);
            state.base_budget = i64::MIN + 255;
            let mut expected = state.clone();
            expected.observed_epoch = 1;
            let outcome = if success {
                expected.remaining = expected.base_budget;
                expected.key_state[..32].fill(9);
                EntropyOutcome::Seed([9; 32])
            } else {
                EntropyOutcome::Unavailable
            };
            assert_eq!(draw_u64(&mut state, 1, || outcome), Err(BudgetOverflow));
            assert_eq!(state, expected);
        }
    }
}
