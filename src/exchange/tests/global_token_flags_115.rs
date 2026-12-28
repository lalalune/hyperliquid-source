//! RE-010 #3912. The xx arm checks the complete token map before merging.
use action_wire::user::nested::global::GlobalVote;
use exchange::{assets::SpotTokenMeta, global_actions::GlobalActionError, orchestrator::Exchange};

fn state() -> Exchange {
    let mut ex = Exchange::new();
    ex.spot_meta.tokens = vec![
        SpotTokenMeta {
            sz_decimals: 0,
            wei_decimals: 0
        };
        12
    ];
    ex.global_settings.xx.extend([2, 11]);
    ex
}

fn apply(ex: &mut Exchange, rows: Vec<(u64, bool)>) -> Result<(), GlobalActionError> {
    let vote = GlobalVote::xx(rows);
    assert_eq!(vote.selector().index(), 71);
    ex.apply_global(0, &vote, |_| panic!("unexpected token name lookup"))
}

#[test]
fn xx_merges_instead_of_replacing_and_checks_the_last_valid_index() {
    let mut ex = state();
    apply(&mut ex, vec![]).unwrap();
    assert_eq!(ex.global_settings.xx, [2, 11].into());
    let changes: Vec<_> = (1..=10).map(|k| (k, k % 2 == 1)).collect();
    for _ in 0..2 {
        apply(&mut ex, changes.clone()).unwrap();
        assert_eq!(ex.global_settings.xx, [1, 3, 5, 7, 9, 11].into());
    }
    apply(&mut ex, vec![(2, true), (11, false)]).unwrap();
    assert_eq!(ex.global_settings.xx, [1, 2, 3, 5, 7, 9].into());
}

#[test]
fn xx_validates_length_then_range_then_reserved_keys_before_any_update() {
    let mut ex = state();
    ex.end_state.special_token = Some(4);
    let before = ex.global_settings.clone();
    let mut check = |rows, status, detail| {
        assert_eq!(
            apply(&mut ex, rows),
            Err(GlobalActionError::Rejected { status, detail })
        );
        assert_eq!(ex.global_settings, before);
    };
    let mut long: Vec<_> = (0..10).map(|k| (k, false)).collect();
    long.push((u64::MAX, true));
    check(long, 0x158, None);
    for flag in [false, true] {
        check(vec![(0, flag)], 0xfa, None);
        check(vec![(2, false), (4, flag)], 0xfa, None);
        check(
            vec![(0, flag), (4, flag), (12, flag), (u64::MAX, flag)],
            0xfa,
            Some(12),
        );
        check(
            vec![(1, true), (2, false), (u64::MAX, flag)],
            0xfa,
            Some(u64::MAX),
        );
    }
}

#[test]
fn xx_zero_is_out_of_range_when_the_token_table_is_empty() {
    let mut ex = Exchange::new();
    apply(&mut ex, vec![]).unwrap();
    assert_eq!(
        apply(&mut ex, vec![(0, false)]),
        Err(GlobalActionError::Rejected {
            status: 0xfa,
            detail: Some(0),
        })
    );
}
