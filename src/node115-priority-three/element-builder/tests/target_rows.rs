//! Rows interpreted from the node #115 instructions by
//! research/work-items/RE-010-node115-bole-reserve-upsert/verify.py.

use node115_element_builder::*;
use std::collections::{BTreeMap, BTreeSet};

fn number(text: &str) -> u64 {
    text.parse().unwrap()
}

fn optional(text: &str) -> Option<u64> {
    (text != "-").then(|| number(text))
}

fn change(text: &str) -> Change {
    match text {
        "-" => Change::Keep,
        "clear" => Change::Clear,
        value => Change::Set(number(value)),
    }
}

fn clock(words: &[&str]) -> [u32; 3] {
    std::array::from_fn(|i| words[i].parse().unwrap())
}

fn reserve(text: &str) -> Reserve {
    let f: Vec<_> = text.split(',').collect();
    assert_eq!(f.len(), 22);
    let side = |at: usize| ShareState {
        total_shares: number(f[at]),
        mint_cap: number(f[at + 1]),
        user_mint_cap: number(f[at + 2]),
        index: number(f[at + 3]),
    };
    Reserve {
        ltv: optional(f[0]),
        oracle_px: number(f[1]),
        balances: std::array::from_fn(|i| number(f[2 + i])),
        min_oracle_px: number(f[5]),
        max_oracle_px: number(f[6]),
        borrow_state: side(7),
        supply_state: side(11),
        rate_curve: std::array::from_fn(|i| number(f[15 + i])),
        last_accrual: clock(&f[19..22]),
    }
}

fn patch(text: &str) -> ReservePatch {
    let f: Vec<_> = text.split(',').collect();
    assert_eq!(f.len(), 12);
    ReservePatch {
        rate_curve: (f[0] != "-").then(|| {
            let words: Vec<_> = f[0].split('/').map(number).collect();
            words.try_into().unwrap()
        }),
        borrow_mint_cap: optional(f[1]),
        supply_mint_cap: optional(f[2]),
        borrow_user_mint_cap: optional(f[3]),
        supply_user_mint_cap: optional(f[4]),
        ltv: change(f[5]),
        min_oracle_px: change(f[6]),
        max_oracle_px: change(f[7]),
        oracle_px: number(f[8]),
        now: clock(&f[9..12]),
    }
}

fn quotes(text: &str) -> BTreeSet<u64> {
    text.split(',').filter(|key| *key != "-").map(number).collect()
}

fn render(violation: &Violation) -> String {
    match *violation {
        Violation::Config {
            token,
            is_quote_token,
            has_ltv,
            borrows_allowed,
            user_borrows_allowed,
            has_min_oracle_px,
            has_max_oracle_px,
        } => {
            let flags = [
                is_quote_token,
                has_ltv,
                borrows_allowed,
                user_borrows_allowed,
                has_min_oracle_px,
                has_max_oracle_px,
            ];
            let flags: String = flags.iter().map(|flag| if *flag { '1' } else { '0' }).collect();
            format!("config:{token}:{flags}")
        }
        Violation::BorrowCap { token, borrow, supply } => format!("cap:{token}:{borrow}:{supply}"),
        Violation::UserBorrowCap { token, borrow, supply } => {
            format!("user_cap:{token}:{borrow}:{supply}")
        }
    }
}

#[test]
fn checks_match_the_target() {
    let mut seen = 0;
    for line in include_str!("violations.tsv").lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let found = reserve(f[2]).violations(number(f[0]), &quotes(f[1]));
        let found: Vec<_> = found.iter().map(render).collect();
        assert_eq!(if found.is_empty() { "-".into() } else { found.join(" ") }, f[3], "{line}");
        seen += 1;
    }
    assert_eq!(seen, VIOLATION_ROWS);
}

#[test]
fn upserts_match_the_target() {
    let (mut created, mut patched, mut rejected) = (0, 0, 0);
    for line in include_str!("upserts.tsv").lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let token = number(f[0]);
        let stored = (f[3] != "-").then(|| reserve(f[3]));
        let mut neighbour = reserve(NEIGHBOUR);
        let mut map = BTreeMap::new();
        for key in [1, 9] {
            neighbour.oracle_px = key;
            map.insert(key, neighbour);
        }
        map.extend(stored.map(|value| (token, value)));
        let mut expected = map.clone();
        let want = match f[4] {
            "4" => Err(Rejected),
            "17" => Ok(()),
            other => panic!("unexpected result byte {other}"),
        };
        if want.is_ok() {
            expected.insert(token, reserve(f[5]));
        }
        assert_eq!(upsert_reserve(&mut map, token, &quotes(f[1]), &patch(f[2])), want, "{line}");
        assert_eq!(map, expected, "{line}");
        match (want, stored) {
            (Err(_), _) => rejected += 1,
            (_, Some(_)) => patched += 1,
            _ => created += 1,
        }
    }
    assert_eq!((created, patched, rejected), UPSERT_ROWS);
}

#[test]
fn cap_limits_match_the_target() {
    let (mut accepted, mut refused) = (0, 0);
    for line in include_str!("caps.tsv").lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let patch = ReservePatch {
            borrow_mint_cap: optional(f[0]),
            supply_mint_cap: optional(f[1]),
            borrow_user_mint_cap: optional(f[2]),
            supply_user_mint_cap: optional(f[3]),
            ..Default::default()
        };
        assert_eq!(if patch.caps_in_range() { "ok" } else { "340" }, f[4], "{line}");
        *(if f[4] == "ok" { &mut accepted } else { &mut refused }) += 1;
    }
    assert_eq!((accepted, refused), (81, 544));
}

const NEIGHBOUR: &str = "-,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20";
const VIOLATION_ROWS: usize = 469;
const UPSERT_ROWS: (usize, usize, usize) = (29, 139, 534);
