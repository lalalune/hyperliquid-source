//! The member fraction of the deposit votes set through #115's threshold setter.
//!
//! Each row of `oracle.tsv` is one step that tools/x86_115.py ran through the
//! target bytes with Bridge2 inside an exchange image: a vote (`0x44d6400`,
//! then `0x44d6680` if it decides), new validator powers, or a set step, which
//! runs the setter `0x54cf1b0` for selector 0 and so the dispatcher
//! `0x54cae80`, the recheck `0x36879a0` and, per decided deposit, the credit
//! `0x54ee070` with its finish `0x44d6680`. The state is read back from the
//! native maps after every step. The rows of a scenario share one state.

use std::collections::BTreeSet;

use bridge::{
    Bridge2State, BridgeMachineError, BridgeTime, DepositElectorate, DepositOutcome, DepositVotePayload,
    DepositVoter, EthEventId, Node115BridgeEvent, ValidatorSetSnapshot, ValidatorStake,
    BRIDGE2_MAINNET_ADDRESS,
};
use global_constants::ChainName;

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-009-i3923-deposit-recheck-credit-115/oracle.tsv");

type Address = [u8; 20];

fn numbers(text: &str, separator: char) -> Vec<u64> {
    let parts = text.split(separator).filter(|part| *part != "-");
    parts.map(|part| part.parse().unwrap()).collect()
}

fn address(index: u64) -> Address {
    [index as u8; 20]
}

fn event(block_number: u64, t: u64, log_index: u64, hash: u64, tag: u64) -> EthEventId {
    assert_eq!(tag, 0, "the scenarios vote on deposits only");
    EthEventId {
        block_number,
        t,
        log_index,
        tx_hash: [hash as u8; 32],
        event_type: Node115BridgeEvent::Deposit,
    }
}

fn joined<T>(items: impl Iterator<Item = T>, separator: &str, text: impl Fn(T) -> String) -> String {
    items.map(text).collect::<Vec<_>>().join(separator)
}

fn or_dash(text: String) -> String {
    if text.is_empty() { "-".into() } else { text }
}

fn voters<const N: usize>(set: &BTreeSet<[u8; N]>) -> String {
    joined(set.iter(), ".", |a| a[0].to_string())
}

fn report(payload: &DepositVotePayload) -> String {
    format!("{}:{}", payload.usd, payload.user[0])
}

fn state_text(state: &Bridge2State) -> [String; 3] {
    let votes = joined(state.eth_id_to_deposit_votes.entries.iter(), " ", |(event, entry)| {
        let groups = joined(entry.votes.iter(), ",", |(payload, by)| {
            format!("{}={}/{}", report(payload), voters(&by.validators), voters(&by.members))
        });
        let decided = entry.decided.as_ref().map_or("-".into(), report);
        format!("{}.{}[{decided}]{groups}", event.block_number, event.log_index)
    });
    let finished = joined(state.finished_deposits_data.iter(), " ", |(event, deposit)| {
        let at = deposit.finalized_time;
        let paid = report(&deposit.payload);
        format!("{}.{}={paid}@{}/{}/{}", event.block_number, event.log_index, at.days_or_signed, at.secs, at.nanos)
    });
    [state.bal.to_string(), or_dash(votes), or_dash(finished)]
}

fn vote_text(result: Result<DepositOutcome, BridgeMachineError>, payload: &DepositVotePayload) -> String {
    match result {
        Ok(DepositOutcome::Recorded) => "ok|-|-".into(),
        Ok(DepositOutcome::Finished { credited }) => format!("ok|{}|{}", report(payload), u8::from(credited)),
        Err(error) => {
            let detail = match &error {
                BridgeMachineError::AmountOutOfRange(usd) => format!("usd={usd}"),
                _ => "-".into(),
            };
            format!("{:#x}|{detail}|-", error.discriminant().unwrap())
        }
    }
}

fn validators(powers: &str) -> ValidatorSetSnapshot {
    let validators = numbers(powers, ',').into_iter().zip(1..).map(|(power, index)| ValidatorStake {
        key: [index as u8; 32],
        hot_address: address(index),
        cold_address: [0; 20],
        power,
    });
    ValidatorSetSnapshot { epoch: 7, validators: validators.collect() }
}

fn time(text: &str) -> BridgeTime {
    let time: Vec<i64> = text.split('/').map(|part| part.parse().unwrap()).collect();
    BridgeTime::new(time[0] as i32, time[1] as u32, time[2] as u32)
}

#[test]
fn every_interpreted_step_is_reproduced() {
    let mut state = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
    let mut snapshot = validators("-");
    let mut scenario = "";
    let (mut rows, mut scenarios, mut sets, mut decided) = (0, 0, 0, 0);
    for line in ORACLE.lines().skip(1) {
        let cells: Vec<&str> = line.split('\t').collect();
        let [name, powers, members, fraction, balance, _places, step, argument, at, result, _credit, expected @ ..] =
            cells.as_slice()
        else {
            panic!("{line}");
        };
        if *name != scenario {
            scenario = name;
            scenarios += 1;
            state = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
            state.bal = balance.parse().unwrap();
            state.eth_id_to_deposit_votes.member_fraction = f64::from_bits(u64::from_str_radix(fraction, 16).unwrap());
            snapshot = validators(powers);
        }
        let members: BTreeSet<Address> = numbers(members, ',').into_iter().map(address).collect();
        let electorate = DepositElectorate { validators: &snapshot, members: &members };
        match *step {
            "P" => snapshot = validators(argument),
            "F" => {
                let fraction = f64::from_bits(u64::from_str_radix(argument, 16).unwrap());
                let outcome = state.set_deposit_member_fraction(fraction, time(at), electorate);
                let text = joined(outcome.iter(), ";", |(event, payload, _)| {
                    format!("{}.{}:{}", event.block_number, event.log_index, report(payload))
                });
                assert_eq!(&or_dash(text), result, "{line}");
                let credited = outcome.iter().all(|(_, payload, credited)| *credited == (payload.usd >= 5_000_000));
                assert!(credited, "{line}");
                sets += 1;
                decided += outcome.len();
            }
            voter => {
                let sender = address(voter[1..].parse().unwrap());
                let voter = if voter.starts_with('V') {
                    DepositVoter::Validator(sender)
                } else {
                    DepositVoter::Member(sender)
                };
                let (at_event, paid) = argument.split_once('/').unwrap();
                let [block, t, log_index, hash, tag] = numbers(at_event, '.')[..] else { panic!("{line}") };
                let [usd, user] = numbers(paid, ':')[..] else { panic!("{line}") };
                let payload = DepositVotePayload { user: address(user), usd };
                let outcome =
                    state.vote_eth_deposit(voter, &event(block, t, log_index, hash, tag), &payload, time(at), electorate);
                assert_eq!(&vote_text(outcome, &payload), result, "{line}");
            }
        }
        assert_eq!(state_text(&state), expected, "{line}");
        rows += 1;
    }
    assert_eq!((scenarios, rows, sets, decided), EXPECTED_COUNTS);
}

/// Scenarios, rows, set steps and deposits decided by set steps in `oracle.tsv`.
const EXPECTED_COUNTS: (usize, usize, usize, usize) = (78, 1114, 249, 59);
