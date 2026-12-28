//! RE-010 #3912. One common result for each input across three #115 executors.
use action_wire::user::nested::global::{GlobalVote, VoteKkk};
use exchange::{
    dex_registry::sweep::{Controls, Sweep, SweepState},
    global_actions::GlobalActionError,
    orchestrator::Exchange,
};

const CASES: &str =
    include_str!("../../../research/work-items/RE-010-i3912-order-setting-votes-115/settings.txt");

#[test]
fn messagepack_settings_apply_in_order() {
    let mut counts = [0; 3];
    for line in CASES.lines().skip(1) {
        let row: Vec<_> = line.split_whitespace().collect();
        let number = |i: usize| row[i].parse::<u64>().unwrap();
        let raw = row[11];
        let bytes: Vec<_> = (0..raw.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
            .collect();
        let vote = GlobalVote::decode(&bytes).unwrap();
        let child = match row[1] {
            "e" => VoteKkk::E,
            "n" => VoteKkk::N,
            "t" => VoteKkk::T,
            "m" => VoteKkk::M(number(2)),
            _ => panic!("bad child"),
        };
        let kind = match number(0) {
            124 => {
                assert_eq!(vote, GlobalVote::kkk(child));
                Sweep::Pool
            }
            126 => {
                assert_eq!(vote, GlobalVote::mmm(child));
                Sweep::Items
            }
            _ => panic!("bad tag"),
        };
        assert!(GlobalVote::decode(&bytes[..bytes.len() - 1]).is_none());
        let mut exchange = Exchange::new();
        exchange.global_settings.order_settings = SweepState {
            pool: Controls {
                flag: number(3) & 1 != 0,
                value: 11,
            },
            items: Controls {
                flag: number(3) & 2 != 0,
                value: 22,
            },
        };
        let before = exchange.global_settings.clone();
        let mut after = before.clone();
        after.order_settings = SweepState {
            pool: Controls {
                flag: number(7) == 1,
                value: number(8),
            },
            items: Controls {
                flag: number(9) == 1,
                value: number(10),
            },
        };
        let expected = match row[4] {
            "0x1a2" => Ok(()),
            "0x154" => Err(GlobalActionError::Rejected {
                status: 0x154,
                detail: Some(number(5)),
            }),
            _ => panic!("bad status"),
        };
        let result = exchange.apply_global(0, &vote, |_| unreachable!());
        if number(6) == 1 {
            assert_eq!(result, Err(GlobalActionError::Unsupported));
            assert_eq!(exchange.global_settings, before);
        } else {
            assert_eq!(result, expected, "{line}");
            assert_eq!(exchange.global_settings, after);
        }
        exchange.global_settings = before;
        let mut called = 0;
        let result = exchange.apply_order_setting(
            &vote,
            Some(&mut |state, actual| {
                assert_eq!(actual, kind);
                assert_eq!(state.global_settings, after, "flag visible at call");
                called += 1;
            }),
        );
        assert_eq!(called, number(6));
        assert_eq!(result, expected);
        assert_eq!(exchange.global_settings, after);
        counts[if called != 0 {
            2
        } else {
            usize::from(result.is_err())
        }] += 1;
    }
    assert_eq!(counts, [40, 24, 8]);
}

#[test]
fn unrelated_vote_cannot_request_a_sweep() {
    let mut exchange = Exchange::new();
    let before = exchange.global_settings.clone();
    let result =
        exchange.apply_order_setting(&GlobalVote::jjj(true), Some(&mut |_, _| unreachable!()));
    assert_eq!(result, Err(GlobalActionError::Unsupported));
    assert_eq!(exchange.global_settings, before);
}
