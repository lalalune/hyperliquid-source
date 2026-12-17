//! Withdrawal signatures, finalization votes and pruning against the
//! interpreted #115 code.
//!
//! Each row of `oracle.tsv` is one step that tools/x86_115.py ran through the
//! target bytes of `0x44d83f0`, `0x44d7210`, `0x44d7b10` or `0x44d7860`, with
//! the state read back from the native maps. The rows of a scenario share one
//! state.

use std::collections::BTreeSet;

use bridge::finalize_vote::FinalizationAction;
use bridge::raw_signature_tracker::OUTSTANDING_VOTE_LIMIT;
use bridge::{
    Bridge2State, BridgeMachineError, BridgeRequestKey, BridgeTime, BridgeVoteOutcome,
    DepositElectorate, DepositVotePayload, DepositVoter, EthEventId, Node115BridgeEvent,
    ValidatorSetSnapshot, ValidatorStake, BRIDGE2_MAINNET_ADDRESS,
};
use global_constants::ChainName;

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-011-node115-bridge-withdrawal-votes/oracle.tsv");

type Address = [u8; 20];

fn address(byte: u64) -> Address {
    [byte as u8; 20]
}

fn time(text: &str) -> BridgeTime {
    let parts: Vec<i32> = text.split('/').map(|part| part.parse().unwrap()).collect();
    BridgeTime::new(parts[0], parts[1] as u32, parts[2] as u32)
}

fn joined<T>(items: impl IntoIterator<Item = T>, separator: &str, text: impl FnMut(T) -> String) -> String {
    items.into_iter().map(text).collect::<Vec<_>>().join(separator)
}

fn key(key: &BridgeRequestKey) -> String {
    format!("{}.{}", key.address[0], key.word)
}

/// #115 stores the position of a validator, and the model its signer. With
/// two positions for one signer, the last votes.
fn state_text(state: &Bridge2State, set: &ValidatorSetSnapshot) -> Vec<String> {
    let position = |signer: &Address| {
        let found = set.validators.iter().rposition(|v| v.hot_address == *signer);
        (found.unwrap() + 1).to_string()
    };
    assert!(state.withdrawal_signatures.keys().eq(state.pending_withdrawals.keys()));
    let pending = joined(&state.pending_withdrawals, " ", |(k, request)| {
        let terms = format!("{}:{}", request.usd, request.destination[0]);
        let signed = if request.signed { format!("signed:{terms}") } else { "open".into() };
        let signatures = joined(&state.withdrawal_signatures[k], "+", |(signer, signature)| {
            assert_eq!(*signature, [signature[0]; 65]);
            format!("{}#{}", position(signer), signature[0])
        });
        format!("{}[{signed}]{terms}={signatures}", key(k))
    });
    let votes = joined(&state.withdrawal_finalized_votes, " ", |(k, votes)| {
        let votes = joined(votes, ",", |(hash, by)| format!("{}:{}", hash[0], joined(by, "+", position)));
        format!("{}={votes}", key(k))
    });
    let finished = joined(&state.finished_withdrawal_to_time, " ", |(k, at)| {
        format!("{}@{}/{}/{}", key(k), at.days_or_signed, at.secs, at.nanos)
    });
    let deposits = joined(state.finished_deposits_data.keys(), " ", |event| {
        format!("{}.{}", event.block_number, event.log_index)
    });
    let mut out = vec![pending, votes, finished, deposits];
    out.iter_mut().filter(|text| text.is_empty()).for_each(|text| text.push('-'));
    out.extend([state.last_pruned_deposit_block_number.to_string(), state.bal.to_string()]);
    out
}

fn refused(error: BridgeMachineError) -> String {
    match error {
        BridgeMachineError::AmountOutOfRange(usd) => format!("0x154:{usd}"),
        error => format!("{:#x}", error.discriminant().unwrap()),
    }
}

fn step(state: &mut Bridge2State, set: &ValidatorSetSnapshot, text: &str) -> String {
    let words: Vec<&str> = text.split(' ').collect();
    let number = |index: usize| words[index].parse::<u64>().unwrap();
    match words[0] {
        "open" => {
            state.request_withdrawal(address(number(1)), address(number(2)), number(3), number(4)).unwrap();
            "ok".into()
        }
        "prune" => {
            state.prune(time(words[1]));
            "ok".into()
        }
        "deposit" => {
            let event = EthEventId {
                block_number: number(1),
                t: 5,
                event_type: Node115BridgeEvent::Deposit,
                log_index: number(2),
                tx_hash: [0x44; 32],
            };
            let payload = DepositVotePayload { user: address(0x42), usd: 6_000_000 };
            let electorate = DepositElectorate { validators: set, members: &BTreeSet::new() };
            let voter = DepositVoter::Validator(address(1));
            let result = state.vote_eth_deposit(voter, &event, &payload, time(words[3]), electorate);
            result.map_or_else(refused, |_| "ok".into())
        }
        "sign" => {
            let recovered = number(7);
            let [voter, user, destination] = [1, 2, 3].map(|index| address(number(index)));
            let signature = [number(6) as u8; 65];
            let result = state.sign_withdrawal(
                voter, user, destination, number(4), number(5), signature, set,
                |_, given| {
                    assert_eq!(*given, signature);
                    (recovered != 0).then(|| address(recovered))
                },
            );
            result.map_or_else(refused, |_| "ok".into())
        }
        "final" => {
            let action = FinalizationAction {
                hash: [number(6) as u8; 32],
                nonce: number(5),
                amount: number(4),
                user: address(number(2)),
                destination: address(number(3)),
            };
            match state.vote_withdrawal_finalized(address(number(1)), &action, time(words[7]), set) {
                Ok(BridgeVoteOutcome::QuorumReached { .. }) => format!("decided:{}", action.hash[0]),
                Ok(_) => "ok".into(),
                Err(error) => refused(error),
            }
        }
        _ => panic!("{text}"),
    }
}

#[test]
fn every_interpreted_step_is_reproduced() {
    let mut state = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
    let (mut scenario, mut rows) = ("", 0);
    for line in ORACLE.lines().skip(1) {
        let cells: Vec<&str> = line.split('\t').collect();
        if cells[0] != scenario {
            scenario = cells[0];
            state = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
            state.bal = 10u64.pow(18);
        }
        let validators = cells[1].split(',').filter(|cell| *cell != "-").map(|cell| {
            let (power, signer) = cell.split_once(':').unwrap();
            let hot_address = address(signer.parse().unwrap());
            ValidatorStake { hot_address, cold_address: [0; 20], power: power.parse().unwrap() }
        });
        let set = ValidatorSetSnapshot { epoch: 7, validators: validators.collect() };
        let result = step(&mut state, &set, cells[2]);
        assert_eq!(result, cells[3], "{line}");
        assert_eq!(state_text(&state, &set), cells[4..], "{line}");
        rows += 1;
    }
    assert_eq!(rows, 1184);
}

/// `cmp rax, 0x897; ja` at `0x368cc5c`. verify.py runs the same case in the
/// target code with the limit patched to 3.
#[test]
fn a_voter_has_a_bounded_number_of_open_reports() {
    let stake = |byte| ValidatorStake { hot_address: address(byte), cold_address: [0; 20], power: 1 };
    let set = ValidatorSetSnapshot { epoch: 7, validators: vec![stake(1), stake(2), stake(3)] };
    let mut state = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
    let full = OUTSTANDING_VOTE_LIMIT + 1;
    for nonce in 1..=full + 2 {
        state.request_withdrawal(address(9), address(8), 0, nonce).unwrap();
    }
    let mut vote = |voter, nonce| {
        let action =
            FinalizationAction { hash: [7; 32], nonce, amount: 0, user: address(9), destination: address(8) };
        let outcome = state.vote_withdrawal_finalized(address(voter), &action, BridgeTime::default(), &set);
        let decided = matches!(outcome.unwrap(), BridgeVoteOutcome::QuorumReached { .. });
        (decided, state.withdrawal_finalized_votes.len() as u64)
    };
    for nonce in 1..=full {
        assert_eq!(vote(1, nonce), (false, nonce));
    }
    assert_eq!(vote(1, full + 1), (false, full));
    // A report somebody else made first is not counted against the limit, and
    // a decided one no longer counts.
    assert_eq!(vote(2, full + 1), (false, full + 1));
    assert_eq!(vote(1, full + 1), (false, full + 1));
    assert_eq!(vote(2, 1), (false, full + 1));
    assert_eq!(vote(3, 1), (true, full));
    assert_eq!(vote(1, full + 2), (false, full));
    assert_eq!(vote(2, 2), (false, full));
    assert_eq!(vote(3, 2), (true, full - 1));
    assert_eq!(vote(1, full + 2), (false, full));
}
