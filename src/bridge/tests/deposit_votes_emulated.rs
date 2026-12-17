//! Bridge deposit votes against the interpreted #115 code.
//!
//! Each row of `oracle.tsv` is one vote that tools/x86_115.py ran through the
//! target bytes of `0x44d6400` and `0x44d6680`, with the state read back from
//! the native maps. The rows of a scenario share one state.

use std::collections::BTreeSet;

use bridge::raw_signature_tracker::OUTSTANDING_VOTE_LIMIT;
use bridge::{
    Bridge2State, BridgeMachineError, BridgeTime, DepositElectorate, DepositOutcome, DepositVotePayload,
    DepositVoter, EthEventId, Node115BridgeEvent, ValidatorSetSnapshot, ValidatorStake,
    BRIDGE2_MAINNET_ADDRESS,
};
use global_constants::ChainName;

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-011-node115-bridge-deposit-votes/oracle.tsv");

type Address = [u8; 20];

fn numbers(text: &str, separator: char) -> Vec<u64> {
    let parts = text.split(separator).filter(|part| *part != "-");
    parts.map(|part| part.parse().unwrap()).collect()
}

fn address(index: u64) -> Address {
    [index as u8; 20]
}

fn event_type(tag: u64) -> Node115BridgeEvent {
    use Node115BridgeEvent::*;
    [
        Deposit,
        InvalidatedWithdrawal,
        RequestedWithdrawal,
        FinalizedWithdrawal,
        FinalizedValidatorSetUpdate,
        RequestedValidatorSetUpdateEvent,
    ]
    .into_iter()
    .find(|event| u64::from(event.tag()) == tag)
    .unwrap()
}

fn event(block_number: u64, t: u64, log_index: u64, hash: u64, tag: u64) -> EthEventId {
    EthEventId { block_number, t, log_index, tx_hash: [hash as u8; 32], event_type: event_type(tag) }
}

fn joined<T>(items: impl Iterator<Item = T>, separator: &str, text: impl Fn(T) -> String) -> String {
    items.map(text).collect::<Vec<_>>().join(separator)
}

fn or_dash(text: String) -> String {
    if text.is_empty() { "-".into() } else { text }
}

/// Validator keys are shown by index and members by address byte; both are the
/// first address byte here.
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
        format!(
            "{}.{}={}@{}/{}/{}",
            event.block_number,
            event.log_index,
            report(&deposit.payload),
            at.days_or_signed,
            at.secs,
            at.nanos
        )
    });
    [state.bal.to_string(), or_dash(votes), or_dash(finished)]
}

fn result_text(
    result: Result<DepositOutcome, BridgeMachineError>,
    payload: &DepositVotePayload,
) -> [String; 3] {
    let dash = || String::from("-");
    match result {
        Ok(DepositOutcome::Recorded) => ["ok".into(), dash(), dash()],
        Ok(DepositOutcome::Finished { credited }) => {
            ["ok".into(), report(payload), u8::from(credited).to_string()]
        }
        Err(error) => {
            let detail = match &error {
                BridgeMachineError::AmountOutOfRange(usd) => format!("usd={usd}"),
                BridgeMachineError::NotDepositEvent(event) => format!("want=0,got={}", event.tag()),
                _ => dash(),
            };
            [format!("{:#x}", error.discriminant().unwrap()), detail, dash()]
        }
    }
}

#[test]
fn every_interpreted_vote_is_reproduced() {
    let mut state = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
    let mut scenario = "";
    let (mut rows, mut scenarios) = (0, 0);
    for line in ORACLE.lines().skip(1) {
        let cells: Vec<&str> = line.split('\t').collect();
        let [name, powers, members, fraction, balance, pruned, voter, at, paid, time, expected @ .., _log] =
            cells.as_slice()
        else {
            panic!("{line}");
        };
        if *name != scenario {
            scenario = name;
            scenarios += 1;
            state = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
            state.bal = balance.parse().unwrap();
            state.last_pruned_deposit_block_number = pruned.parse().unwrap();
            state.eth_id_to_deposit_votes.member_fraction =
                f64::from_bits(u64::from_str_radix(fraction, 16).unwrap());
        }
        let validators = numbers(powers, ',').into_iter().zip(1..).map(|(power, index)| {
            ValidatorStake { key: [index as u8; 32], hot_address: address(index), cold_address: [0; 20], power }
        });
        let validators = ValidatorSetSnapshot { epoch: 7, validators: validators.collect() };
        let members = numbers(members, ',').into_iter().map(address).collect();
        let sender = address(voter[1..].parse().unwrap());
        let voter =
            if voter.starts_with('V') { DepositVoter::Validator(sender) } else { DepositVoter::Member(sender) };
        let [block, t, log_index, hash, tag] = numbers(at, '.')[..] else { panic!("{line}") };
        let [usd, user] = numbers(paid, ':')[..] else { panic!("{line}") };
        let time: Vec<i32> = time.split('/').map(|part| part.parse().unwrap()).collect();
        let now = BridgeTime::new(time[0], time[1] as u32, time[2] as u32);
        let payload = DepositVotePayload { user: address(user), usd };
        let result = state.vote_eth_deposit(
            voter,
            &event(block, t, log_index, hash, tag),
            &payload,
            now,
            DepositElectorate { validators: &validators, members: &members },
        );
        let actual = [result_text(result, &payload), state_text(&state)].concat();
        assert_eq!(actual, expected, "{line}");
        rows += 1;
    }
    assert_eq!((scenarios, rows), (84, 1105));
}

/// `cmp rax, 0x897; ja` at `0x368dc2c`. verify.py runs the same case in the
/// target code with the limit patched to 3.
#[test]
fn a_voter_has_a_bounded_number_of_open_reports() {
    let validators = [1, 2].map(|index| ValidatorStake {
        key: [index as u8; 32],
        hot_address: address(index),
        cold_address: [0; 20],
        power: 1,
    });
    let validators = ValidatorSetSnapshot { epoch: 7, validators: validators.into() };
    let members = BTreeSet::new();
    let electorate = DepositElectorate { validators: &validators, members: &members };
    let mut state = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
    let payload = DepositVotePayload { user: address(9), usd: 5_000_000 };
    let mut vote = |voter, block| {
        let voter = DepositVoter::Validator(address(voter));
        let outcome =
            state.vote_eth_deposit(voter, &event(block, 0, 0, 0, 0), &payload, BridgeTime::default(), electorate);
        (outcome.unwrap(), state.eth_id_to_deposit_votes.entries.len() as u64)
    };
    let full = OUTSTANDING_VOTE_LIMIT + 1;
    for block in 1..=full {
        assert_eq!(vote(1, block), (DepositOutcome::Recorded, block));
    }
    assert_eq!(vote(1, full + 1), (DepositOutcome::Recorded, full));
    // A report somebody else made first is not counted against the limit, and
    // a decided one no longer counts.
    assert_eq!(vote(2, full + 1), (DepositOutcome::Recorded, full + 1));
    assert_eq!(vote(1, full + 1), (DepositOutcome::Finished { credited: true }, full + 1));
    assert_eq!(vote(2, 1), (DepositOutcome::Finished { credited: true }, full + 1));
    assert_eq!(vote(1, full + 2), (DepositOutcome::Recorded, full + 2));
}
