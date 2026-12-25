//! The serialized Bridge2 state after every step, against the interpreted #115 code
//! (`RE-011-i3917-bridge-state-bytes-sequence`).
//!
//! Each row of `oracle.tsv` is one step that `tools/x86_115.py` ran on a native Bridge2 image, and
//! the bytes `0x44d2370` then wrote for that image, as a difference from the row before. The model
//! takes the same steps, and `encode_bridge2_msgpack` must give the same bytes after each of them.
//! `maturity.tsv` holds what `0x57f2610` alone does with one record.

use std::collections::BTreeSet;

use bridge::dvp::matures_at;
use bridge::state_rmp::encode_bridge2_msgpack;
use bridge::{
    Bridge2State, DepositElectorate, DepositOutcome, DepositVotePayload, DepositVoter, EthEventId,
    Node115BridgeEvent, ValidatorCounterMap, BRIDGE2_MAINNET_ADDRESS,
};
use global_constants::ChainName;

/// The steps that both sequences have, and their notation.
#[path = "joint_sequence_emulated.rs"]
mod joint;
use joint::{address, parse_history, time};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-011-i3917-bridge-state-bytes-sequence/oracle.tsv");
const MATURITY: &str =
    include_str!("../../../research/work-items/RE-011-i3917-bridge-state-bytes-sequence/maturity.tsv");

fn unhex(text: &str) -> Vec<u8> {
    let digits = text.trim_start_matches('-');
    (0..digits.len()).step_by(2).map(|at| u8::from_str_radix(&digits[at..at + 2], 16).unwrap()).collect()
}

fn float(text: &str) -> f64 {
    f64::from_bits(u64::from_str_radix(text, 16).unwrap())
}

fn members(text: &str, separator: char) -> BTreeSet<[u8; 20]> {
    let members = text.split(separator).filter(|member| *member != "-");
    members.map(|member| address(member.parse().unwrap())).collect()
}

struct Run {
    state: Bridge2State,
    members: BTreeSet<[u8; 20]>,
    users: ValidatorCounterMap,
    selected: u64,
}

impl Run {
    fn new(cells: &[&str]) -> Self {
        let mut state = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
        // The interpreted runs start from zero bytes, also for `dvpd`, which #115 starts with 10.
        (state.bal, state.dvpd) = (10u64.pow(18), 0.0);
        let mut users = ValidatorCounterMap::new();
        users.insert(address(34), 1000);
        Self { state, members: members(cells[3], ','), users, selected: cells[2].parse().unwrap() }
    }

    fn step(&mut self, history: &str, text: &str) -> String {
        let history = parse_history(history);
        let electorate = DepositElectorate { validators: &history[&self.selected], members: &self.members };
        let words: Vec<&str> = text.split(' ').collect();
        match words[0] {
            "start" | "compact" => "ok".into(),
            "members" => {
                self.members = members(words[1], '/');
                "ok".into()
            }
            "delay" => {
                self.state.dvpd = float(words[1]);
                "ok".into()
            }
            "fraction" => {
                self.state.eth_id_to_deposit_votes.hsc_i = float(words[2]);
                let decided = self.state.set_deposit_member_fraction(float(words[1]), time(words[3]), electorate);
                let told = decided.iter().map(|(event, payload, credited)| {
                    let credited = u8::from(*credited);
                    let (block, log_index) = (event.block_number, event.log_index);
                    format!("{block}.{log_index}:{}:{}:{credited}", payload.usd, payload.user[0])
                });
                let told = told.collect::<Vec<_>>().join(",");
                if told.is_empty() { "ok".into() } else { told }
            }
            "settle" => {
                self.state.settle_deposits(&self.members, &mut self.users, time(words[1]));
                format!("used:{}", self.users.get(&address(34)).unwrap())
            }
            "vote" => {
                let sender = address(words[1][1..].parse().unwrap());
                let voter = match &words[1][..1] {
                    "V" => DepositVoter::Validator(sender),
                    _ => DepositVoter::Member(sender),
                };
                let event: Vec<u64> = words[2].split('/').map(|part| part.parse().unwrap()).collect();
                let event = EthEventId {
                    block_number: event[0],
                    t: event[1],
                    log_index: event[2],
                    tx_hash: [event[3] as u8; 32],
                    event_type: Node115BridgeEvent::Deposit,
                };
                let payload =
                    DepositVotePayload { usd: words[3].parse().unwrap(), user: address(words[4].parse().unwrap()) };
                match self.state.vote_eth_deposit(voter, &event, &payload, time(words[5]), electorate) {
                    Ok(DepositOutcome::Recorded) => "ok".into(),
                    Ok(DepositOutcome::Finished { credited }) => {
                        format!("ok:{}:{}:{}", payload.usd, payload.user[0], u8::from(credited))
                    }
                    Err(error) => format!("{:#x}", error.discriminant().unwrap()),
                }
            }
            _ => joint::step(&mut self.state, &history, &mut self.selected, text),
        }
    }
}

#[test]
fn every_step_leaves_the_serialized_state_of_115() {
    let mut run = None;
    let mut bytes = Vec::new();
    let (mut rows, mut scenarios, mut largest, mut settled) = (0, 0, 0, 0);
    for line in ORACLE.lines().skip(1) {
        let cells: Vec<&str> = line.split('\t').collect();
        let [_, history, _, _, step, result, selected, front, back, changed] = cells[..] else { panic!("{line}") };
        if step == "start" {
            run = Some(Run::new(&cells));
            bytes.clear();
            scenarios += 1;
        }
        let run = run.as_mut().unwrap();
        let waiting = run.state.dvp.len();
        assert_eq!(run.step(history, step), result, "{line}");
        assert_eq!(run.selected.to_string(), selected, "{line}");
        let (front, back): (usize, usize) = (front.parse().unwrap(), back.parse().unwrap());
        bytes = [&bytes[..front], &unhex(changed), &bytes[bytes.len() - back..]].concat();
        let written = encode_bridge2_msgpack(&run.state, step != "compact").unwrap();
        assert!(written == bytes, "{line}\n{}\n{}", written.escape_ascii(), bytes.escape_ascii());
        rows += 1;
        largest = largest.max(bytes.len());
        settled += waiting.saturating_sub(run.state.dvp.len());
    }
    assert_eq!((scenarios, rows, largest, settled), EXPECTED);
}

/// Scenarios, rows, bytes of the largest state, and records taken out of `dvp`.
const EXPECTED: (usize, usize, usize, usize) = (30, 2724, 51157, 64);

#[test]
fn records_mature_when_0x57f2610_takes_them() {
    let (mut taken, mut kept) = (0, 0);
    for line in MATURITY.lines().skip(1) {
        let cells: Vec<&str> = line.split('\t').collect();
        let due = matures_at(&time(cells[0]), float(cells[1])) <= time(cells[2]);
        assert_eq!(u8::from(due).to_string(), cells[3], "{line}");
        *(if due { &mut taken } else { &mut kept }) += 1;
    }
    assert_eq!((taken, kept), (332, 556));
}
