use node115_rng_buffer_selection::{
    begin, BudgetOverflow, EntropyOutcome, RefillOutput, State, Step,
};

fn sample_state(cursor: u64, remaining: i64, base_budget: i64, observed_epoch: u64) -> State {
    State {
        cursor,
        remaining,
        base_budget,
        observed_epoch,
        key_state: [0xaa; 48],
        buffer: std::array::from_fn(|i| 0x1000 + i as u32),
    }
}

#[test]
fn buffered_draw_fast_path_and_epoch_sign_bit_wraparound() {
    let mut s = sample_state(63, -500, 512, 0);
    match begin(&mut s, 999) {
        Step::Word(w) => assert_eq!(w, 0x103f),
        _ => panic!("expected buffered word at cursor 63"),
    }
    assert_eq!(s.cursor, 64);
    assert_eq!(s.remaining, -500);

    // Native js checks sign bit of (observed_epoch.wrapping_sub(epoch)):
    // observed=0, epoch=u64::MAX -> diff = 1 (bit 63 clear) -> Refill when remaining > 0.
    let mut wrap_ok = sample_state(64, 1, 512, 0);
    match begin(&mut wrap_ok, u64::MAX) {
        Step::Refill(req) => {
            assert_eq!(req.state().remaining, -255);
            let out = RefillOutput {
                key_state: [0x55; 48],
                words: std::array::from_fn(|i| 0x2000 + i as u32),
            };
            assert_eq!(req.complete(out), 0x2000);
        }
        _ => panic!("expected Refill when wrapping diff has sign bit 0"),
    }
    assert_eq!(wrap_ok.cursor, 1);
    assert_eq!(wrap_ok.key_state, [0x55; 48]);
    match begin(&mut wrap_ok, u64::MAX) {
        Step::Word(w) => assert_eq!(w, 0x2001),
        _ => panic!("expected second word after refill"),
    }

    // diff == 1<<63 sets sign bit -> Entropy even with positive remaining.
    let mut sign_set = sample_state(64, 512, 512, 1u64 << 63);
    assert!(matches!(begin(&mut sign_set, 0), Step::Entropy(_)));
    assert_eq!(sign_set.remaining, 512);
}

#[test]
fn entropy_resume_write_ordering_and_unavailable_contract() {
    // On Seed + BudgetOverflow, #115 (0x5bb9969..0x5bb9971) stores base_budget into remaining
    // before the checked subtraction, alongside seed install + zeroed tail + observed_epoch.
    let mut s = sample_state(64, 0, i64::MIN + 255, 3);
    let Step::Entropy(req) = begin(&mut s, 77) else {
        panic!("expected Entropy when remaining == 0");
    };
    let err = req.resume(EntropyOutcome::Seed([0x33; 32]));
    assert!(matches!(err, Err(BudgetOverflow)));
    assert_eq!(&s.key_state[..32], &[0x33; 32]);
    assert_eq!(&s.key_state[32..], &[0x00; 16]);
    assert_eq!(s.observed_epoch, 77);
    assert_eq!(s.remaining, i64::MIN + 255);

    // On Unavailable + BudgetOverflow, remaining keeps its prior value and key_state stays intact.
    let mut u_ovf = sample_state(64, -7, i64::MIN + 255, 4);
    let Step::Entropy(req_ovf) = begin(&mut u_ovf, 88) else {
        panic!("expected Entropy when remaining < 0");
    };
    let err2 = req_ovf.resume(EntropyOutcome::Unavailable);
    assert!(matches!(err2, Err(BudgetOverflow)));
    assert_eq!(u_ovf.key_state, [0xaa; 48]);
    assert_eq!(u_ovf.observed_epoch, 88);
    assert_eq!(u_ovf.remaining, -7);

    // Exact boundary base_budget == i64::MIN + 256 succeeds with remaining == i64::MIN,
    // and EntropyOutcome::Unavailable leaves key_state untouched.
    let mut u = sample_state(64, -1, i64::MIN + 256, 5);
    let Step::Entropy(req2) = begin(&mut u, 99) else {
        panic!("expected Entropy");
    };
    let refill = req2.resume(EntropyOutcome::Unavailable).unwrap();
    assert_eq!(refill.state().key_state, [0xaa; 48]);
    assert_eq!(refill.state().observed_epoch, 99);
    assert_eq!(refill.state().remaining, i64::MIN);
}
