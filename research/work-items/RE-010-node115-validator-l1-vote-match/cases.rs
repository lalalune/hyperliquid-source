//! Detached inputs from the #115 interpreter. No node code runs here.
use super::*;

pub struct State {
    passed: Option<Action>,
    accept: bool,
}

pub fn process(ctx: &mut State, user: &User, vote: Action) -> Result<u8, Error<'static>> {
    assert_eq!(*user, [1; 20]);
    assert!(ctx.passed.replace(vote).is_none());
    if ctx.accept {
        Ok(0x5a)
    } else {
        Err(Error::Rejected)
    }
}

// Model the separate token validator at 0x4308890.
pub fn check_token(s: &String) -> Result<(), Error<'_>> {
    let bytes = s.as_bytes();
    if (1..=6).contains(&bytes.len())
        && bytes.iter().enumerate().all(|(i, c)| {
            c.is_ascii_uppercase() || (i > 0 && i + 1 == bytes.len() && c.is_ascii_digit())
        })
    {
        Ok(())
    } else {
        Err(Error::Token)
    }
}

fn text(vote: &Action) -> Option<&String> {
    match vote {
        Action::D(s) | Action::P(s, _) | Action::G(s, _) | Action::C(s, _) => Some(s),
        _ => None,
    }
}

fn decode(row: &[&str]) -> Action {
    let flag = row[4] == "1";
    let name = || "x".repeat(row[2].parse().unwrap());
    match row[1] {
        "D" => Action::D(name()),
        "P" => Action::P(name(), flag),
        "G" => Action::G(name(), flag),
        "Q" => Action::Q([2; 20], true),
        "C" => {
            let name = row[3].trim_matches('"').replace("\\xc3\\x89", "É");
            assert_eq!(name.len(), row[2].parse::<usize>().unwrap());
            Action::C(name, [3; 20])
        }
        // Use valid Rust representatives. The interpreter also exercises the
        // unused niche, which is not a valid Rust discriminant.
        "O" => Action::O(match row[0] {
            "O_word_8000000000000000" => Outcome::V1,
            "O_word_800000000000000c" => Outcome::V13,
            _ => Outcome::Data(String::new(), [0; 19]),
        }),
        "E" => Action::E {
            token: 5,
            technical_staker: [6; 20],
            treasury_staker: [7; 20],
            treasury_evm_address: [8; 20],
            evm_rebalance_contract: [9; 20],
        },
        _ => panic!("unexpected variant"),
    }
}

#[test]
fn entry_vectors() {
    let rows = include_str!("../RE-010-node115-validator-l1-vote-behaviour/cases.tsv");
    assert_eq!(rows.lines().count(), 63);
    for line in rows.lines().skip(1) {
        let row: Vec<_> = line.split('\t').collect();
        let vote = decode(&row);
        let mut state = State {
            passed: None,
            accept: row[5] == "1",
        };
        let result = match validator_l1_vote(&vote, &[1; 20], &mut state) {
            Ok(Resp::Voted(0x5a)) => ("accepted:0x5a", "-"),
            Err(Error::NameLength) => ("error", "0x155"),
            Err(Error::TooLong(name)) => {
                assert!(std::ptr::eq(name, text(&vote).unwrap()));
                ("error", "0x158")
            }
            Err(Error::Token) => ("error", "0xfb"),
            Err(Error::Rejected) => ("error", "0x2c"),
            _ => panic!("{line}"),
        };
        assert_eq!(result, (row[6], row[7]), "{line}");
        assert_eq!(state.passed.is_some(), row[9] != "-", "{line}");
        if let Some(passed) = state.passed {
            assert_eq!(passed, vote, "{line}");
            if let Some(s) = text(&passed) {
                assert_eq!(s.capacity(), s.len());
                if !s.is_empty() {
                    assert_ne!(s.as_ptr(), text(&vote).unwrap().as_ptr());
                }
            }
        }
    }
}
