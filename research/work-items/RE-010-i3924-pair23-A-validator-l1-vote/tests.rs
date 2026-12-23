//! Native Rust controls. The target data come from the separately replayed
//! #115 validator-l1-vote-behaviour cases. No captured code is linked.
use super::*;
use std::cell::RefCell;

thread_local! {
    static PASSED: RefCell<Option<Action>> = const { RefCell::new(None) };
}

// Test doubles for the three call contracts outside the compared window.
pub(super) unsafe fn check_token(s: &String) -> Result<(), Error<'_>> {
    if (1..=6).contains(&s.len())
        && s.bytes()
            .enumerate()
            .all(|(i, c)| c.is_ascii_uppercase() || i > 0 && i + 1 == s.len() && c.is_ascii_digit())
    {
        Ok(())
    } else {
        Err(Error::InvalidName)
    }
}

pub(super) unsafe fn clone_outcome(_: &Outcome) -> Outcome {
    Outcome::V2
}

pub(super) unsafe fn submit_vote(
    state: &mut State,
    user: &User,
    vote: Action,
) -> Result<u8, Error<'static>> {
    assert_eq!(*user, [7; 20]);
    PASSED.with(|p| assert!(p.replace(Some(vote)).is_none()));
    if state.0[0] == 1 {
        Ok(0x5a)
    } else {
        Err(Error::VoteRejected)
    }
}

fn text(a: &Action) -> &String {
    match a {
        Action::D(s) | Action::C(s, _) | Action::P(s, _) | Action::G(s, _) => s,
        _ => panic!("unexpected action"),
    }
}

fn sample(row: &[&str]) -> Action {
    let n = row[2].parse::<usize>().unwrap_or_default();
    let flag = row[4] == "1";
    match row[1] {
        "D" => Action::D("x".repeat(n)),
        "P" => Action::P("x".repeat(n), flag),
        "G" => Action::G("x".repeat(n), flag),
        "C" => {
            let s = match row[3] {
                "\"\"" => "",
                "K\\xc3\\x89" => "KÉ",
                "\\xc3\\x89" => "É",
                other => other,
            };
            assert_eq!(s.len(), n);
            Action::C(s.to_owned(), [8; 20])
        }
        "Q" => Action::Q([9; 20], true),
        "E" => Action::E {
            token: u64::MAX,
            technical_staker: [1; 20],
            treasury_staker: [2; 20],
            treasury_evm_address: [3; 20],
            evm_rebalance_contract: [4; 20],
        },
        "O" => Action::O(match row[0] {
            "O_word_0" => Outcome::Data(String::new(), [0; 19]),
            "O_word_8000000000000000" => Outcome::V1,
            "O_word_800000000000000c" => Outcome::V13,
            "O_handler_error" => Outcome::Data("abc".to_owned(), [0; 19]),
            _ => unreachable!(),
        }),
        _ => panic!("unexpected variant"),
    }
}

#[test]
fn target_rows() {
    let rows = std::fs::read_to_string(
        "research/work-items/RE-010-node115-validator-l1-vote-behaviour/cases.tsv",
    )
    .unwrap();
    let mut count = 0;
    for line in rows.lines().skip(1) {
        let row: Vec<_> = line.split('\t').collect();
        // This deliberately unused niche is not a valid Rust Outcome.
        if row[0] == "O_niche_word" {
            continue;
        }
        let action = sample(&row);
        let mut state = State([row[5].parse().unwrap(), 0, 0, 0]);
        let result = validator_l1_vote(&action, &[7; 20], &mut state);
        match (result, row[6], row[7]) {
            (Ok(Resp::Voted(0x5a)), "accepted:0x5a", "-")
            | (Err(Error::VoteRejected), "error", "0x2c")
            | (Err(Error::InvalidName), "error", "0xfb")
            | (Err(Error::NameLength), "error", "0x155") => (),
            (Err(Error::TooLong(s)), "error", "0x158") => assert!(std::ptr::eq(s, text(&action))),
            _ => panic!("reply differs for {}", row[0]),
        }
        let forwarded = PASSED.with(|p| p.take());
        let kind = match &forwarded {
            None => "-".into(),
            Some(Action::O(Outcome::V2)) => "converted".into(),
            Some(Action::Q(u, true)) if *u == [9; 20] => "verbatim".into(),
            Some(Action::E {
                token,
                technical_staker,
                treasury_staker,
                treasury_evm_address,
                evm_rebalance_contract,
            }) => {
                assert_eq!(*token, u64::MAX);
                assert_eq!(
                    (
                        *technical_staker,
                        *treasury_staker,
                        *treasury_evm_address,
                        *evm_rebalance_contract
                    ),
                    ([1; 20], [2; 20], [3; 20], [4; 20])
                );
                "verbatim".into()
            }
            Some(a) => {
                let s = text(a);
                let original = text(&action);
                assert_eq!(s, original);
                assert_eq!(s.capacity(), s.len());
                if !s.is_empty() {
                    assert_ne!(s.as_ptr(), original.as_ptr());
                    assert_eq!(row[10], s.len().to_string());
                }
                match a {
                    Action::D(_) => "D:clone".into(),
                    Action::C(_, u) if *u == [8; 20] => "C:clone,address".into(),
                    Action::P(_, f) => format!("P:clone,flag={}", *f as u8),
                    Action::G(_, f) => format!("G:clone,flag={}", *f as u8),
                    _ => unreachable!(),
                }
            }
        };
        assert_eq!(kind, row[9], "{}", row[0]);
        count += 1;
    }
    assert_eq!(count, 61);
}
