//! Replays the node #115 vectors of RE-008-node115-advance-round-emulation against
//! `round_progression::advance_round`. The expected outcomes come from interpreting the
//! target bytes of 0x2e19920 (see that packet's verify.py); this file parses the retained TSV.
//! Native effects the model does not represent (the minimum vote time at state+0xb90, the
//! shared certified-round cell and the round event) are checked only for their presence.

use std::cell::RefCell;
use std::collections::BTreeMap;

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

/// The emulated pre-state: pending timeouts, a stored TC, counter 6, both flag bytes set and
/// the timer bytes at +0xaa0/+0xac0 from the `timers_in` column.
fn before(cur: u64, voted: u64, timers: &str) -> RoundState {
    let mut state = RoundState::new(SELF, cur);
    state.last_voted_round = voted;
    (state.primary_timer_enabled, state.leader_timer_enabled) = match timers {
        "0:0" => (false, false),
        "1:1" => (true, true),
        other => panic!("timers_in {other}"),
    };
    state.timeouts.push(TimeoutEntry {
        signer: OTHER,
        timeout_round: cur,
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
    assert_eq!(vectors.len(), 30);
    for v in vectors {
        let id = v["id"];
        let cur: u64 = v["cur_round"].parse().unwrap();
        let voted: u64 = v["last_voted"].parse().unwrap();
        let cert: u64 = v["cert_round"].parse().unwrap();
        let schedule = Schedule {
            leader: v["leader_of"].parse().ok(),
            fails: v["leader_of"] == "error",
            asked: RefCell::new(vec![]),
        };
        let opt_tc = (v["tc"] == "some").then(|| tc(cert));
        let mut state = before(cur, voted, v["timers_in"]);
        let untouched = state.clone();
        let report = advance_round(&mut state, cert, opt_tc.clone(), &schedule);
        let effects: Vec<&str> = v["effects"].split(';').collect();

        assert_eq!(report.advanced, v["al"] == "1", "{id}: returned flag");
        if !report.advanced {
            assert_eq!(state, untouched, "{id}: stale certificate changes nothing");
            assert!(effects.iter().all(|e| *e == "-" || e.starts_with("drop_tc")), "{id}");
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

/// Native-only effects retained in the vectors: the minimum vote time is written exactly when
/// no TC is supplied and the certified round differs from the last voted round.
#[test]
fn minimum_vote_time_condition_is_retained() {
    for v in table(ADVANCE) {
        let advanced = v["al"] == "1";
        let expect = advanced && v["tc"] == "none" && v["last_voted"] != v["cert_round"];
        assert_eq!(v["min_vote"] != "=", expect, "{}", v["id"]);
    }
}
