//! Deposits, withdrawals and validator-set changes on one Bridge2 state, against the interpreted
//! #115 code (`RE-011-i3917-bridge-joint-sequence`).
//!
//! Each row of `oracle.tsv` is one step that `tools/x86_115.py` ran through the target bytes of
//! `0x44d6400`/`0x44d6680` (deposit vote and credit), `0x44d83f0` (open a withdrawal), `0x44d7210`
//! (sign it), `0x44d7b10` (finalize it), `0x3688f90` (the round a begin block opens), `0x44d69f0`
//! and `0x44d7f10` (sign and finalize a validator set; the quorum selects the epoch), and
//! `0x44d7860` (prune). All rows of a scenario share one native state, and every step reads the
//! validators of the epoch selected at that point. The whole state is compared after each step.

use std::collections::{BTreeMap, BTreeSet};

use bridge::finalize_vote::FinalizationAction;
use bridge::{
    Bridge2State, BridgeMachineError, BridgeRequestKey, BridgeTime, BridgeVoteOutcome, DepositElectorate,
    DepositOutcome, DepositVotePayload, DepositVoter, EthEventId, Node115BridgeEvent, ValidatorKey,
    ValidatorSetSnapshot, ValidatorSetUpdate, ValidatorStake, BRIDGE2_MAINNET_ADDRESS,
};
use global_constants::ChainName;

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-011-i3917-bridge-joint-sequence/oracle.tsv");

type Address = [u8; 20];

pub fn address(byte: u64) -> Address {
    [byte as u8; 20]
}

/// The native key of the validator at a position of an epoch.
fn key(position: usize) -> ValidatorKey {
    [(0x80 + position) as u8; 32]
}

fn position(key: &ValidatorKey) -> String {
    (key[0] - 0x80).to_string()
}

pub fn time(text: &str) -> BridgeTime {
    let parts: Vec<i64> = text.split('/').map(|part| part.parse().unwrap()).collect();
    BridgeTime::new(parts[0] as i32, parts[1] as u32, parts[2] as u32)
}

fn parse_members(text: &str) -> Vec<(u64, Address, Address)> {
    if text == "-" {
        return Vec::new();
    }
    let member = |cell: &str| {
        let parts: Vec<u64> = cell.split(':').map(|part| part.parse().unwrap()).collect();
        let [stake, signer, cold] = parts[..] else { panic!("{cell}") };
        (stake, address(signer), address(cold))
    };
    text.split(',').map(member).collect()
}

pub fn parse_history(text: &str) -> BTreeMap<u64, ValidatorSetSnapshot> {
    let snapshot = |entry: &str| {
        let (epoch, members) = entry.split_once('=').unwrap();
        let epoch: u64 = epoch.parse().unwrap();
        let validators = parse_members(members).into_iter().enumerate();
        let validators = validators.map(|(index, (power, hot_address, cold_address))| ValidatorStake {
            key: key(index + 1),
            hot_address,
            cold_address,
            power,
        });
        (epoch, ValidatorSetSnapshot { epoch, validators: validators.collect() })
    };
    text.split(' ').map(snapshot).collect()
}

fn joined<T>(items: impl IntoIterator<Item = T>, separator: &str, text: impl FnMut(T) -> String) -> String {
    let text = items.into_iter().map(text).collect::<Vec<_>>().join(separator);
    if text.is_empty() { "-".into() } else { text }
}

fn request(key: &BridgeRequestKey) -> String {
    format!("{}.{}", key.address[0], key.word)
}

fn stamp(at: &BridgeTime) -> String {
    format!("{}/{}/{}", at.days_or_signed, at.secs, at.nanos)
}

fn report(payload: &DepositVotePayload) -> String {
    format!("{}:{}", payload.usd, payload.user[0])
}

fn state_text(state: &Bridge2State, selected: u64) -> Vec<String> {
    let deposit_votes = joined(state.eth_id_to_deposit_votes.entries.iter(), " ", |(event, entry)| {
        let groups = joined(entry.votes.iter(), ",", |(payload, by)| {
            let validators = by.validators.iter().map(position).collect::<Vec<_>>().join(".");
            let members = by.members.iter().map(|a| a[0].to_string()).collect::<Vec<_>>().join(".");
            format!("{}={validators}/{members}", report(payload))
        });
        let decided = entry.decided.as_ref().map_or("-".into(), report);
        format!("{}.{}[{decided}]{groups}", event.block_number, event.log_index)
    });
    let finished_deposits = joined(state.finished_deposits_data.iter(), " ", |(event, deposit)| {
        let at = stamp(&deposit.finalized_time);
        format!("{}.{}={}@{at}", event.block_number, event.log_index, report(&deposit.payload))
    });
    assert!(state.withdrawal_signatures.keys().eq(state.pending_withdrawals.keys()));
    let withdrawals = joined(&state.pending_withdrawals, " ", |(k, pending)| {
        let terms = format!("{}:{}", pending.usd, pending.destination[0]);
        let signed = if pending.signed { format!("signed:{terms}") } else { "open".into() };
        let signatures = state.withdrawal_signatures[k].iter().map(|(signer, signature)| {
            assert_eq!(*signature, [signature[0]; 65]);
            format!("{}#{}", position(signer), signature[0])
        });
        format!("{}[{signed}]{terms}={}", request(k), signatures.collect::<Vec<_>>().join("+"))
    });
    let withdrawal_votes = joined(&state.withdrawal_finalized_votes, " ", |(k, votes)| {
        let votes = joined(votes, ",", |(hash, by)| {
            format!("{}:{}", hash[0], by.iter().map(position).collect::<Vec<_>>().join("+"))
        });
        format!("{}={votes}", request(k))
    });
    let finished = joined(&state.finished_withdrawal_to_time, " ", |(k, at)| format!("{}@{}", request(k), stamp(at)));
    let set_signatures = joined(&state.validator_set_signatures, " ", |(epoch, round)| {
        let tag = if round.decided { "decided" } else { "open" };
        let signatures = round.signatures.iter().map(|(k, signature)| {
            assert_eq!(*signature, [signature[0]; 65]);
            format!("{}#{}", position(k), signature[0])
        });
        format!("{epoch}[{tag}]{}", signatures.collect::<Vec<_>>().join("+"))
    });
    let set_votes = joined(&state.validator_set_finalized_votes, " ", |(epoch, entry)| {
        let tag = if entry.decided { "decided" } else { "open" };
        format!("{epoch}[{tag}]{}", entry.voters.iter().map(position).collect::<Vec<_>>().join("+"))
    });
    vec![
        state.bal.to_string(),
        deposit_votes,
        finished_deposits,
        withdrawals,
        withdrawal_votes,
        finished,
        state.last_pruned_deposit_block_number.to_string(),
        selected.to_string(),
        set_signatures,
        set_votes,
    ]
}

fn refused(error: BridgeMachineError) -> String {
    match error {
        BridgeMachineError::AmountOutOfRange(usd) => format!("0x154:{usd}"),
        error => format!("{:#x}", error.discriminant().unwrap()),
    }
}

pub fn step(
    state: &mut Bridge2State,
    history: &BTreeMap<u64, ValidatorSetSnapshot>,
    selected: &mut u64,
    text: &str,
) -> String {
    let words: Vec<&str> = text.split(' ').collect();
    let number = |index: usize| words[index].parse::<u64>().unwrap();
    // Every step reads the set of the epoch selected now (`+0x58` of the history).
    let valset = &history[selected];
    match words[0] {
        "deposit" => {
            let event = EthEventId {
                block_number: number(2),
                t: 5,
                log_index: number(3),
                tx_hash: [0x44; 32],
                event_type: Node115BridgeEvent::Deposit,
            };
            let payload = DepositVotePayload { user: address(0x42), usd: number(4) };
            let electorate = DepositElectorate { validators: valset, members: &BTreeSet::new() };
            let voter = DepositVoter::Validator(address(number(1)));
            match state.vote_eth_deposit(voter, &event, &payload, time(words[5]), electorate) {
                Ok(DepositOutcome::Recorded) => "ok".into(),
                Ok(DepositOutcome::Finished { credited }) => {
                    format!("ok:{}:{}", report(&payload), u8::from(credited))
                }
                Err(error) => refused(error),
            }
        }
        "open" => {
            state.request_withdrawal(address(number(1)), address(number(2)), number(3), number(4)).unwrap();
            "ok".into()
        }
        "prune" => {
            state.prune(time(words[1]));
            "ok".into()
        }
        "wsign" => {
            let [voter, user, destination] = [1, 2, 3].map(|index| address(number(index)));
            let (signature, recovered) = ([number(6) as u8; 65], number(7));
            let recover = |_: &_, given: &[u8; 65]| {
                assert_eq!(*given, signature);
                (recovered != 0).then(|| address(recovered))
            };
            let result =
                state.sign_withdrawal(voter, user, destination, number(4), number(5), signature, valset, recover);
            result.map_or_else(refused, |_| "ok".into())
        }
        "wfinal" => {
            let action = FinalizationAction {
                hash: [number(6) as u8; 32],
                nonce: number(5),
                amount: number(4),
                user: address(number(2)),
                destination: address(number(3)),
            };
            match state.vote_withdrawal_finalized(address(number(1)), &action, time(words[7]), valset) {
                Ok(BridgeVoteOutcome::QuorumReached { .. }) => format!("decided:{}", action.hash[0]),
                Ok(_) => "ok".into(),
                Err(error) => refused(error),
            }
        }
        "round" => state.open_signature_round(number(1)).map_or_else(refused, |()| "ok".into()),
        "vsign" | "vfinal" => {
            let (voter, epoch) = (address(number(1)), number(2));
            let members: BTreeSet<_> = parse_members(words[3]).into_iter().collect();
            let proposed = ValidatorSetUpdate { epoch, members };
            let recorded = history.get(&epoch).map(|snapshot| snapshot.update().unwrap());
            if words[0] == "vsign" {
                let (signature, recovered) = ([number(4) as u8; 65], number(5));
                let mut recoveries = 0;
                let result =
                    state.sign_validator_set_update(voter, &proposed, signature, valset, recorded.as_ref(), |_, given| {
                        assert_eq!(*given, signature);
                        recoveries += 1;
                        (recovered != 0).then(|| address(recovered))
                    });
                return format!("{}/{recoveries}", result.map_or_else(refused, |_| "ok".into()));
            }
            match state.vote_validator_set_finalized(voter, &proposed, valset, recorded.as_ref()) {
                Ok(BridgeVoteOutcome::QuorumReached { .. }) => {
                    *selected = epoch;
                    "ok".into()
                }
                Ok(_) => "ok".into(),
                Err(error) => refused(error),
            }
        }
        _ => panic!("{text}"),
    }
}

#[test]
fn every_interpreted_joint_step_is_reproduced() {
    let fresh = || {
        let mut state = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
        state.bal = 10u64.pow(18);
        state.eth_id_to_deposit_votes.member_fraction = 0.0;
        state
    };
    let mut state = fresh();
    let (mut history, mut selected) = (BTreeMap::new(), 0);
    let (mut scenario, mut scenarios, mut rows, mut changes) = ("", 0, 0, 0);
    for line in ORACLE.lines().skip(1) {
        let cells: Vec<&str> = line.split('\t').collect();
        assert_eq!(cells.len(), 15, "{line}");
        if cells[0] != scenario {
            scenario = cells[0];
            scenarios += 1;
            state = fresh();
            history = parse_history(cells[1]);
            selected = cells[2].parse().unwrap();
        }
        let before = selected;
        let result = step(&mut state, &history, &mut selected, cells[3]);
        assert_eq!(result, cells[4], "{line}");
        assert_eq!(state_text(&state, selected), cells[5..], "{line}");
        changes += usize::from(selected != before);
        rows += 1;
    }
    assert_eq!((scenarios, rows, changes), (27, 1768, 27));
}
