//! Replays the node #115 multi-step traces of RE-008-node115-consensus-multistep-trace
//! through one `HotStuffVoteState` and one `RoundState` per trace. Every expected value
//! comes from interpreting the target bytes of 0x2e08750, 0x2e1fe30, 0x2cacdb0 (with its
//! map helpers), 0x2e19920 and 0x2e154e0 on one persistent state (see that packet's
//! verify.py); this file only parses the retained trace.tsv. After every step the model
//! state is compared with the emulated state, so a divergence at one step is reported there
//! even when later steps would hide it.

use std::cell::RefCell;
use std::collections::BTreeMap;

use node115_consensus::round_progression::{CertifiedMark, PackedDateTime};
use node115_consensus::voting::StoredQc;
use node115_consensus::{
    Address, AdvanceRoundReport, AdvanceTransitionKind, BuiltTimeoutCertificate, HotStuffVoteState,
    OutboundMessageKind, ProposerProvider, QcSummary, RoundState, advance_round,
};

const TRACE: &str =
    include_str!("../../../research/work-items/RE-008-node115-consensus-multistep-trace/trace.tsv");

const SELF: Address = [
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40,
    0x41, 0x42, 0x43, 0x44,
];
const OTHER: Address = [0x61; 20];

/// The stub schedule of verify.py: this node leads every third round.
#[derive(Default)]
struct Schedule {
    asked: RefCell<Vec<u64>>,
}

impl ProposerProvider for Schedule {
    fn proposer_for_round(&self, round: u64) -> Option<Address> {
        self.asked.borrow_mut().push(round);
        Some(if round % 3 == 0 { SELF } else { OTHER })
    }
}

/// verify.py `h`: the stand-in block hash of a label.
fn h(label: &str) -> [u8; 32] {
    let raw = label.as_bytes();
    std::array::from_fn(|i| ((i * 0x1d) as u8) ^ raw[i % raw.len()])
}

fn hex32(text: &str) -> [u8; 32] {
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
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

fn num(text: &str) -> u64 {
    text.parse().unwrap()
}

fn construct(limit: u64) -> (HotStuffVoteState, RoundState) {
    let mut vote = HotStuffVoteState::default();
    vote.certified_fifo.limit = limit;
    vote.highest_qc = Some(StoredQc::Summary(QcSummary {
        round: 0,
        block_hash: h("g0"),
    }));
    let mut rounds = RoundState::new(SELF, 1);
    rounds.vote_pacing_enabled = true;
    rounds.certified_mark_seed = CertifiedMark::Other;
    rounds.shared_certified_mark = CertifiedMark::Unset;
    (vote, rounds)
}

fn kind_tag(kind: OutboundMessageKind) -> &'static str {
    match kind {
        OutboundMessageKind::LocalTimeout => "2",
        OutboundMessageKind::LastTimeoutCertificate => "3",
    }
}

/// Native effects of one round advance, in the order 0x2e19920 emits them, from the model's
/// report and proposer queries; the history word is the highest QC's +0x40 (1000 + round).
fn advance_effects(
    report: &AdvanceRoundReport,
    asked: &[u64],
    history: u64,
    has_tc: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    if !report.advanced {
        if has_tc {
            out.push("drop_tc".to_string());
        }
        assert!(asked.is_empty(), "stale advance asked {asked:?}");
        return out;
    }
    let mut queries = asked.iter();
    if has_tc {
        for _ in 0..2 {
            out.push(format!("proposer:{}:{history}", queries.next().unwrap()));
        }
        let kind = match report.transition_kind.unwrap() {
            AdvanceTransitionKind::SameRoundUnvoted => 0,
            AdvanceTransitionKind::SameRoundVoted => 1,
            AdvanceTransitionKind::SkippedRound => 2,
        };
        out.push(format!(
            "event:1:{kind}:{}:{}",
            report.previous_round, report.new_round
        ));
    } else {
        assert!(report.transition_kind.is_none());
        out.push(format!(
            "event:0:-:{}:{}",
            report.previous_round, report.new_round
        ));
    }
    out.push(format!("counter:{}", report.metric_code.unwrap() as u32));
    out.push("drop_timeouts".to_string());
    assert!(report.primary_timer_reset);
    out.push("timer:primary".to_string());
    out.push(format!("proposer:{}:{history}", queries.next().unwrap()));
    if report.leader_timer_reset {
        out.push("timer:leader".to_string());
    }
    assert!(queries.next().is_none());
    out
}

fn highest(vote: &HotStuffVoteState) -> QcSummary {
    vote.highest_qc.as_ref().unwrap().summary()
}

#[test]
fn multistep_traces_match_node115() {
    let rows = table(TRACE);
    assert_eq!(rows.len(), 105);
    let mut state: Option<(HotStuffVoteState, RoundState)> = None;
    let mut checked = 0;
    for row in &rows {
        let id = row["id"];
        let step = row["step"];
        let effects: Vec<&str> = match row["effects"] {
            "-" => vec![],
            // Frees come from the map's representation change (ring -> tree), which the
            // model's BTreeMap does not have.
            text => text
                .split(';')
                .filter(|e| !e.starts_with("free:"))
                .collect(),
        };
        let mut expected_effects: Vec<String> = Vec::new();
        if step == "construct" {
            state = Some(construct(num(row["input"].strip_prefix("limit=").unwrap())));
        }
        let (vote, rounds) = state.as_mut().unwrap();
        let schedule = Schedule::default();
        match step {
            "construct" => {}
            "qc" => {
                let mut parts = row["input"].split(':');
                let round = num(parts.next().unwrap());
                let label = parts.next().unwrap();
                assert_eq!(hex32(parts.next().unwrap()), h(label), "{id}: hash");
                let before = highest(vote);
                let outcome = vote.process_qc(
                    rounds,
                    &schedule,
                    QcSummary {
                        round,
                        block_hash: h(label),
                    },
                );
                assert_eq!(
                    row["al"],
                    if outcome.advance.advanced { "1" } else { "0" },
                    "{id}: al"
                );
                assert_eq!(
                    row["replaced"] == "yes",
                    outcome.updated_highest_qc,
                    "{id}: replaced"
                );
                if let Some(alert) = outcome.equivocation_alert {
                    let existing = row["certified"]
                        .split_once(':')
                        .unwrap()
                        .1
                        .split(',')
                        .find_map(|pair| pair.strip_prefix(&format!("{round}=")))
                        .unwrap();
                    assert_eq!(alert.round, round, "{id}");
                    assert_eq!(alert.conflicting_hash, h(label), "{id}");
                    assert_eq!(alert.existing_hash, h(existing), "{id}");
                    expected_effects.push(format!("conflict:{round}:{label}:{existing}"));
                }
                // The rejected or replaced QC's (empty) signature map is dropped.
                expected_effects.push("drop_sigs".to_string());
                let history = 1000
                    + if outcome.updated_highest_qc {
                        round
                    } else {
                        before.round
                    };
                expected_effects.extend(advance_effects(
                    &outcome.advance,
                    &schedule.asked.borrow(),
                    history,
                    false,
                ));
            }
            "tc" => {
                let round = num(row["input"]);
                let tc = BuiltTimeoutCertificate {
                    round,
                    high_qc_round: highest(vote).round,
                    high_qc: 0,
                    signers: vec![],
                };
                let report = advance_round(rounds, round, Some(tc), &schedule);
                assert_eq!(
                    row["al"],
                    if report.advanced { "1" } else { "0" },
                    "{id}: al"
                );
                expected_effects.extend(advance_effects(
                    &report,
                    &schedule.asked.borrow(),
                    1000 + highest(vote).round,
                    true,
                ));
            }
            "timeout" => {
                let had_tc = rounds.last_tc.as_ref().map(|tc| tc.round);
                rounds.broadcast_local_timeout();
                // 0x2786260 signs (round, highest QC); the TC clone follows when one is held.
                let qc = highest(vote);
                expected_effects.push(format!(
                    "sign:{}:{}:{}:{}",
                    rounds.round,
                    qc.round,
                    label_of(row, &qc.block_hash),
                    1000 + qc.round
                ));
                if let Some(round) = had_tc {
                    expected_effects.push(format!("clone_tc:{round}"));
                }
            }
            "clock" => {
                let mut parts = row["input"].split(':');
                let date = i32::from_str_radix(parts.next().unwrap().trim_start_matches("0x"), 16)
                    .unwrap();
                let secs: u32 = parts.next().unwrap().parse().unwrap();
                let nanos: u32 = parts.next().unwrap().parse().unwrap();
                rounds.clock = (date, secs, nanos);
            }
            other => panic!("{id}: step {other}"),
        }
        assert_eq!(effects, expected_effects, "{id}: effects");

        // Whole-state comparison after the step.
        assert_eq!(num(row["round"]), rounds.round, "{id}: round");
        assert_eq!(num(row["voted"]), rounds.last_voted_round, "{id}: voted");
        let mut hq = row["highest"].split(':');
        let qc = highest(vote);
        assert_eq!(num(hq.next().unwrap()), qc.round, "{id}: highest round");
        assert_eq!(h(hq.next().unwrap()), qc.block_hash, "{id}: highest hash");
        assert_eq!(
            num(hq.next().unwrap()),
            1000 + qc.round,
            "{id}: highest history word"
        );
        let order: Vec<u64> = match row["fifo"] {
            "-" => vec![],
            text => text.split(',').map(num).collect(),
        };
        assert_eq!(
            order,
            Vec::from(vote.certified_fifo.order.clone()),
            "{id}: fifo order"
        );
        let certified: BTreeMap<u64, [u8; 32]> = match row["certified"].split_once(':').unwrap().1 {
            "-" => BTreeMap::new(),
            text => text
                .split(',')
                .map(|pair| {
                    let (key, label) = pair.split_once('=').unwrap();
                    (num(key), h(label))
                })
                .collect(),
        };
        assert_eq!(certified, vote.certified_blocks, "{id}: certified map");
        let flags = format!(
            "{}:{}",
            rounds.timed_out_this_round as u8, rounds.secondary_timeout_flag as u8
        );
        assert_eq!(row["flags"], flags, "{id}: flags");
        assert_eq!(num(row["counter"]), rounds.timeout_counter, "{id}: counter");
        let last_tc = match &rounds.last_tc {
            None => "none".to_string(),
            Some(tc) => format!("round={}", tc.round),
        };
        assert_eq!(row["last_tc"], last_tc, "{id}: last TC");
        let timers = format!(
            "{}:{}",
            rounds.primary_timer_enabled as u8, rounds.leader_timer_enabled as u8
        );
        assert_eq!(row["timers"], timers, "{id}: timer flags");
        let mv: PackedDateTime = rounds.min_vote_time;
        assert_eq!(
            row["min_vote"],
            format!("{:#x}:{}:{}", mv.0, mv.1, mv.2),
            "{id}: min vote time"
        );
        let cell = match rounds.shared_certified_mark {
            CertifiedMark::Unset => "2:0".to_string(),
            CertifiedMark::Round(round) => format!("1:{round}"),
            CertifiedMark::Other => panic!("{id}: tag-0 cell never expected"),
        };
        assert_eq!(row["cell"], cell, "{id}: shared mark");
        let outbound: Vec<&str> = rounds.outbound.iter().copied().map(kind_tag).collect();
        let expected_outbound = if row["outbound"] == "-" {
            String::new()
        } else {
            row["outbound"].to_string()
        };
        assert_eq!(
            expected_outbound,
            outbound.join(","),
            "{id}: outbound queue"
        );
        checked += 1;
    }
    assert_eq!(checked, 105);
}

/// Label of a hash among the labels a row names (highest QC or certified rows).
fn label_of(row: &BTreeMap<&str, &str>, hash: &[u8; 32]) -> String {
    let hq = row["highest"].split(':').nth(1).unwrap();
    if &h(hq) == hash {
        return hq.to_string();
    }
    panic!("{}: unknown highest QC hash", row["id"]);
}
