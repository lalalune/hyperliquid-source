//! What the closure in 0x514ef40 / 0x57d4af0 does, stated from its instructions.
use base::l1_map::L1Map;
use chrono::{NaiveDate, NaiveDateTime, TimeDelta};
use cons::ema::TimedEma;
use cons::rounds::{Address, Log, Round, Stats, retain};
use std::collections::BTreeSet;

fn at(millis: i64) -> NaiveDateTime {
    NaiveDate::from_ymd_opt(2026, 12, 1).unwrap().and_hms_opt(0, 0, 0).unwrap() + TimeDelta::milliseconds(millis)
}
fn user(n: u8) -> Address {
    [n; 20]
}
fn stats() -> Stats {
    Stats { latest: None, ema: TimedEma::new(1.0, at(-100_000)), round: 0, last: at(0) }
}
fn run(now: i64, start: i64, votes: &[(u8, i64)]) -> (usize, L1Map<Address, Stats>, L1Map<Address, Log>) {
    let mut rounds = L1Map::default();
    let mut users = L1Map::default();
    for (n, t) in votes {
        users.insert(user(*n), at(*t));
    }
    rounds.insert(7u64, Round { users, at: at(1000), id: 0 });
    let members: BTreeSet<Address> = [user(1), user(2), user(3)].into();
    let (mut all, mut logs) = (L1Map::default(), L1Map::default());
    for n in 1..4 {
        all.insert(user(n), stats());
    }
    retain(&mut rounds, &at(now), &members, &at(start), &mut all, &mut logs);
    (rounds.iter().count(), all, logs)
}

#[test]
fn a_round_stays_until_200_ms_have_passed() {
    let (left, all, logs) = run(1199, 0, &[(1, 1010)]);
    assert_eq!((left, logs.iter().count()), (1, 0));
    assert!(all.iter().all(|(_, s)| s.latest.is_none() && s.round == 0));
    // 0x514f13d: the round stays only when its deadline is later than now.
    assert_eq!(run(1200, 0, &[(1, 1010)]).0, 0);
}

#[test]
fn each_known_voter_gets_its_latency_and_a_line() {
    // 1: in time. 2: late. 9: not in the table of validators, no line. 3: no vote.
    let (left, all, logs) = run(2000, 5000, &[(1, 1050), (2, 1300), (9, 1010)]);
    assert_eq!(left, 0);
    let row = |n| all.iter().find(|(u, _)| **u == user(n)).unwrap().1;
    assert_eq!((row(1).latest, row(1).round, row(1).last), (Some(0.05), 7, at(1050)));
    assert_eq!((row(2).latest, row(2).round, row(2).last), (Some(0.3), 7, at(0)));
    assert_eq!((row(3).latest, row(3).round), (None, 0));
    assert_eq!(logs.iter().map(|(u, _)| *u).collect::<Vec<_>>(), [user(1), user(2)]);
}

#[test]
fn a_vote_before_the_round_counts_as_zero() {
    let (_, all, _) = run(2000, 5000, &[(1, 900)]);
    assert_eq!(all.iter().next().unwrap().1.latest, Some(0.0));
}

#[test]
fn a_member_without_a_vote_in_time_gets_400_ms_after_the_start() {
    let sum = |all: &L1Map<Address, Stats>, n| all.iter().find(|(u, _)| **u == user(n)).unwrap().1.ema.tracker().try_value();
    let (_, before, _) = run(2000, 2000, &[(1, 1050)]);
    assert_eq!(sum(&before, 3), stats().ema.tracker().try_value());
    let (_, after, _) = run(2000, 0, &[(1, 1050), (2, 1300)]);
    assert_eq!((sum(&after, 1), sum(&after, 2), sum(&after, 3)), (Some(0.05), Some(0.4), Some(0.4)));
}
