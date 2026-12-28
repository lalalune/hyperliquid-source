//! #3912. Writes and partial failure in the three #115 UU arms.
use action_wire::user::nested::global::{GlobalVote, UpperUu};
use exchange::{
    global_actions::{GlobalActionError, OutcomeConstants},
    orchestrator::Exchange,
};

const LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;

fn apply(
    ex: &mut Exchange,
    [mti, mdo, mdod, mnd, mao, mnao, mnaq]: [Option<u64>; 7],
    den: Option<bool>,
) -> Result<(), GlobalActionError> {
    let vote = GlobalVote::UU(UpperUu {
        mti,
        mdo,
        mdod,
        mnd,
        mao,
        mnao,
        mnaq,
        den,
    });
    assert_eq!(vote.selector().index(), 90);
    ex.apply_global(0, &vote, |_| panic!("no token lookup"))
}

fn read(ex: &Exchange) -> ([u64; 7], bool) {
    let OutcomeConstants {
        mti,
        mdo,
        mdod,
        mnd,
        mao,
        mnao,
        mnaq,
        den,
    } = ex.global_settings.outcome_constants;
    ([mti, mdo, mdod, mnd, mao, mnao, mnaq], den)
}

#[test]
fn uu_skips_missing_fields_and_distinguishes_zero_and_false() {
    let mut ex = Exchange::new();
    ex.global_settings.upper_vv = true;
    ex.outcome.flagged = true;
    let initial = [11, 12, 13, 14, 15, 16, 17];
    apply(&mut ex, initial.map(Some), Some(true)).unwrap();
    apply(&mut ex, [None; 7], None).unwrap();
    assert_eq!(read(&ex), (initial, true));
    for i in 0..7 {
        let mut change = [None; 7];
        change[i] = Some(0);
        apply(&mut ex, change, None).unwrap();
        let expected = std::array::from_fn(|n| if n <= i { 0 } else { initial[n] });
        assert_eq!(read(&ex), (expected, true));
    }
    apply(&mut ex, [Some(LIMIT - 1); 7], Some(false)).unwrap();
    assert_eq!(read(&ex), ([LIMIT - 1; 7], false));
    assert!(ex.global_settings.upper_vv && ex.outcome.flagged);
}

#[test]
fn uu_stops_at_first_bad_number_after_writing_the_valid_prefix() {
    for bad in [LIMIT, u64::MAX] {
        for i in 0..7 {
            let mut ex = Exchange::new();
            apply(&mut ex, [Some(7); 7], Some(true)).unwrap();
            let mut change = [Some(LIMIT - 1); 7];
            change[i] = Some(bad);
            if i < 6 {
                change[i + 1] = Some(LIMIT + 1);
            }
            assert_eq!(
                apply(&mut ex, change, Some(false)),
                Err(GlobalActionError::Rejected {
                    status: 0x154,
                    detail: Some(bad),
                })
            );
            let expected = std::array::from_fn(|n| if n < i { LIMIT - 1 } else { 7 });
            assert_eq!(read(&ex), (expected, true));
        }
    }
}
