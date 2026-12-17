//! Replays the node #115 vectors of RE-008-node115-advance-round-emulation against
//! `round_progression::advance_round`. The expected outcomes come from interpreting the
//! target bytes of 0x2e19920 (see that packet's verify.py); this file parses the retained TSV.
//! The minimum vote time at state+0xb90 and the shared certified mark at [state+0xa8]+0x18 are
//! compared by value; the round event is checked through its TC byte and kind.

use std::cell::RefCell;
use std::collections::BTreeMap;

use node115_consensus::round_progression::{CertifiedMark, PackedDateTime};
use node115_consensus::{
    Address, BuiltTimeoutCertificate, ProposerProvider, RoundState, TimeoutEntry, advance_round,
};

const ADVANCE: &str =
    include_str!("../../../research/work-items/RE-008-node115-advance-round-emulation/advance.tsv");

const SELF: Address = [
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40,
    0x41, 0x42, 0x43, 0x44,
];
const OTHER: Address = [0x61; 20];

struct Schedule {
    leader: Option<u64>,
    fails: bool,
    asked: RefCell<Vec<u64>>,
}

impl ProposerProvider for Schedule {
    fn proposer_for_round(&self, round: u64) -> Option<Address> {
        self.asked.borrow_mut().push(round);
        if self.fails {
            None
        } else if self.leader == Some(round) {
            Some(SELF)
        } else {
            Some(OTHER)
        }
    }
}

fn table(text: &str) -> Vec<BTreeMap<&str, &str>> {
    let mut lines = text.lines();
    let header: Vec<&str> = lines.next().unwrap().split('\t').collect();
    lines
        .map(|line| {
            let cells: Vec<&str> = line.split('\t').collect();
            assert_eq!(cells.len(), header.len(), "{line}");
            header.iter().copied().zip(cells).collect()
        })
        .collect()
}

fn tc(round: u64) -> BuiltTimeoutCertificate {
    BuiltTimeoutCertificate {
        round,
        high_qc_round: round.saturating_sub(1),
        high_qc: 0,
        signers: vec![],
    }
}

/// Little-endian unsigned field of `len` bytes at byte `at` of a hex string.
fn le(hex: &str, at: usize, len: usize) -> u64 {
    (at..at + len)
        .rev()
        .fold(0, |acc, i| acc << 8 | u64::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

/// A `tag:value` input column (`local`, `cell_in`) as the model's mark.
fn mark(cell: &str) -> CertifiedMark {
    match cell.split_once(':').unwrap() {
        ("2", _) => CertifiedMark::Unset,
        ("0", _) => CertifiedMark::Other,
        ("1", round) => CertifiedMark::Round(round.parse().unwrap()),
        other => panic!("mark {other:?}"),
    }
}

/// The emulated cell after the call: its first 16 bytes, or "=" when the 48 bytes are unchanged.
fn mark_after(cell: &str, before: CertifiedMark) -> CertifiedMark {
    match (cell, cell.len()) {
        ("=", _) => before,
        (hex, 32) => match le(hex, 0, 8) {
            2 => CertifiedMark::Unset,
            0 => CertifiedMark::Other,
            1 => CertifiedMark::Round(le(hex, 8, 8)),
            tag => panic!("cell tag {tag}"),
        },
        other => panic!("cell {other:?}"),
    }
}

/// The emulated 12 bytes at +0xb90 after the call, or "=" when unchanged.
fn time_after(min_vote: &str, before: PackedDateTime) -> PackedDateTime {
    match (min_vote, min_vote.len()) {
        ("=", _) => before,
        (hex, 24) => (le(hex, 0, 4) as u32 as i32, le(hex, 4, 4) as u32, le(hex, 8, 4) as u32),
        other => panic!("min_vote {other:?}"),
    }
}

/// The emulated pre-state: pending timeouts, a stored TC, counter 6, both flag bytes set,
/// the timer bytes at +0xaa0/+0xac0 from `timers_in`, the clock at +0xb9c from `date` and
/// `now`, the earliest vote time 0x11/0x22/0x33 at +0xb90, the pacing byte, the seed
/// (`local`) and the shared mark (`cell_in`).
fn before(v: &BTreeMap<&str, &str>) -> RoundState {
    let mut state = RoundState::new(SELF, v["cur_round"].parse().unwrap());
    state.last_voted_round = v["last_voted"].parse().unwrap();
    let (seconds, nanos) = v["now"].split_once('.').unwrap();
    let date = u32::from_str_radix(v["date"].trim_start_matches("0x"), 16).unwrap();
    state.clock = (date as i32, seconds.parse().unwrap(), nanos.parse().unwrap());
    state.min_vote_time = (0x11, 0x22, 0x33);
    state.vote_pacing_enabled = v["pacing"] == "1";
    state.certified_mark_seed = mark(v["local"]);
    state.shared_certified_mark = mark(v["cell_in"]);
    (state.primary_timer_enabled, state.leader_timer_enabled) = match v["timers_in"] {
        "0:0" => (false, false),
        "1:1" => (true, true),
        other => panic!("timers_in {other}"),
    };
    state.timeouts.push(TimeoutEntry {
        signer: OTHER,
        timeout_round: state.round,
        high_qc_round: 0,
        stake_lookup_round: 0,
        high_qc: 0,
        signature: [0; 65],
    });
    state.last_tc = Some(tc(1));
    state.timeout_counter = 6;
    state.timed_out_this_round = true;
    state.secondary_timeout_flag = true;
    state
}

#[test]
fn advance_round_matches_emulated_target() {
    let vectors = table(ADVANCE);
    assert_eq!(vectors.len(), 50);
    for v in vectors {
        let id = v["id"];
        let cur: u64 = v["cur_round"].parse().unwrap();
        let cert: u64 = v["cert_round"].parse().unwrap();
        let schedule = Schedule {
            leader: v["leader_of"].parse().ok(),
            fails: v["leader_of"] == "error",
            asked: RefCell::new(vec![]),
        };
        let opt_tc = (v["tc"] == "some").then(|| tc(cert));
        let mut state = before(&v);
        let untouched = state.clone();
        let report = advance_round(&mut state, cert, opt_tc.clone(), &schedule);
        let effects: Vec<&str> = v["effects"].split(';').collect();

        assert_eq!(report.advanced, v["al"] == "1", "{id}: returned flag");
        if !report.advanced {
            assert_eq!(state, untouched, "{id}: stale certificate changes nothing");
            assert!(effects.iter().all(|e| *e == "-" || e.starts_with("drop_tc")), "{id}");
            let outputs = ["new_round", "timeouts", "last_tc", "counter", "flags", "primary"];
            assert!(outputs.iter().chain(&["leader", "min_vote", "cell"]).all(|c| v[c] == "="), "{id}");
            continue;
        }
        let new_round = if v["new_round"] == "=" { cur } else { v["new_round"].parse().unwrap() };
        assert_eq!((report.new_round, state.round), (new_round, new_round), "{id}");
        assert!(state.timeouts.is_empty() && v["timeouts"] != "=", "{id}: timeouts reset");
        assert_eq!(state.last_tc, opt_tc, "{id}: TC stored");
        assert_eq!(v["last_tc"], if opt_tc.is_some() { "some" } else { "none" }, "{id}");
        assert_eq!((state.timeout_counter, v["counter"]), (0, "0000000000000000"), "{id}");
        assert_eq!(v["flags"], "0000", "{id}");
        assert!(!state.timed_out_this_round && !state.secondary_timeout_flag, "{id}");
        // A timer byte the target leaves unchanged ("=") keeps its pre-state value.
        let flag = |column: &str, preset: bool| if v[column] == "=" { preset } else { v[column] == "01" };
        assert_eq!(state.primary_timer_enabled, flag("primary", untouched.primary_timer_enabled), "{id}");
        assert!(state.primary_timer_enabled && report.primary_timer_reset, "{id}: primary timer");
        assert!(effects.contains(&"timer:primary:5004.150000000"), "{id}: primary timer reset");
        assert_eq!(state.leader_timer_enabled, flag("leader", untouched.leader_timer_enabled), "{id}");
        let leader_reset = effects.contains(&"timer:leader:5001.350000000");
        assert_eq!(report.leader_timer_reset, leader_reset, "{id}: leader timer reset");
        let min_vote = time_after(v["min_vote"], untouched.min_vote_time);
        assert_eq!(state.min_vote_time, min_vote, "{id}: minimum vote time");
        let shared = mark_after(v["cell"], untouched.shared_certified_mark);
        assert_eq!(state.shared_certified_mark, shared, "{id}: shared certified mark");
        assert_eq!(state.certified_mark_seed, untouched.certified_mark_seed, "{id}: seed");
        let inputs = (untouched.clock, untouched.vote_pacing_enabled);
        assert_eq!((state.clock, state.vote_pacing_enabled), inputs, "{id}: clock and pacing");

        let counter = effects.iter().find_map(|e| e.strip_prefix("counter:")).unwrap();
        assert_eq!(format!("{}:1", report.metric_code.unwrap() as u32), counter, "{id}: counter code");
        let event: Vec<&str> =
            effects.iter().find_map(|e| e.strip_prefix("event:")).unwrap().split(':').collect();
        match report.transition_kind {
            Some(kind) => assert_eq!((event[0], event[1]), ("1", &*(kind as u8).to_string()), "{id}"),
            None => assert_eq!(event[0], "0", "{id}"),
        }
        let native_rounds: Vec<u64> = effects
            .iter()
            .filter_map(|e| e.strip_prefix("proposer:"))
            .map(|e| e.split(':').next().unwrap().parse().unwrap())
            .collect();
        assert_eq!(*schedule.asked.borrow(), native_rounds, "{id}: proposer queries");
    }
}
