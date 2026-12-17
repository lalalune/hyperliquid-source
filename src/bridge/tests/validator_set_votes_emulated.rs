//! Validator-set signature rounds, signing, finalization votes, and request hashing against the
//! interpreted #115 code (`0x3688f90`, `0x44d69f0`, `0x44d7f10`, `0x4526230`).
//!
//! Each row of `oracle.tsv` is one step that `tools/x86_115.py` ran through the target bytes, with
//! the state read back from the native maps. The rows of a scenario share one state.

use std::collections::{BTreeMap, BTreeSet};

use bridge::raw_signature_tracker::OUTSTANDING_VOTE_LIMIT;
use bridge::{
    Bridge2State, BridgeMachineError, BridgeVoteOutcome, ValidatorKey, ValidatorSetSnapshot,
    ValidatorSetUpdate, ValidatorStake, BRIDGE2_MAINNET_ADDRESS,
};
use global_constants::ChainName;

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-011-node115-bridge-validator-set-votes/oracle.tsv");
const REQUESTS: &str =
    include_str!("../../../research/work-items/RE-011-node115-bridge-validator-set-votes/requests.tsv");

type Address = [u8; 20];

fn address(byte: u64) -> Address {
    [byte as u8; 20]
}

fn key(position: usize) -> ValidatorKey {
    [(0x80 + position) as u8; 32]
}

fn parse_members(text: &str) -> Vec<(u64, Address, Address)> {
    if text == "-" {
        return Vec::new();
    }
    text.split(',')
        .map(|cell| {
            let mut parts = cell.split(':');
            let stake = parts.next().unwrap().parse().unwrap();
            let signer = address(parts.next().unwrap().parse().unwrap());
            let other = address(parts.next().unwrap().parse().unwrap());
            assert!(parts.next().is_none(), "{cell}");
            (stake, signer, other)
        })
        .collect()
}

fn parse_history(text: &str) -> BTreeMap<u64, ValidatorSetSnapshot> {
    if text == "-" {
        return BTreeMap::new();
    }
    text.split(' ')
        .map(|entry| {
            let (epoch, members) = entry.split_once('=').unwrap();
            let epoch: u64 = epoch.parse().unwrap();
            let validators = parse_members(members)
                .into_iter()
                .enumerate()
                .map(|(index, (power, hot_address, cold_address))| ValidatorStake {
                    key: key(index + 1),
                    hot_address,
                    cold_address,
                    power,
                })
                .collect();
            (epoch, ValidatorSetSnapshot { epoch, validators })
        })
        .collect()
}

fn joined<T>(items: impl IntoIterator<Item = T>, sep: &str, f: impl FnMut(T) -> String) -> String {
    items.into_iter().map(f).collect::<Vec<_>>().join(sep)
}

fn or_dash(text: String) -> String {
    if text.is_empty() { "-".into() } else { text }
}

fn state_text(state: &Bridge2State, selected: u64) -> [String; 3] {
    let signatures = joined(&state.validator_set_signatures, " ", |(epoch, round)| {
        let tag = if round.decided { "decided" } else { "open" };
        let sigs = joined(&round.signatures, "+", |(k, sig)| {
            assert_eq!(*sig, [sig[0]; 65]);
            format!("{}#{}", k[0] - 0x80, sig[0])
        });
        format!("{epoch}[{tag}]{sigs}")
    });
    let votes = joined(&state.validator_set_finalized_votes, " ", |(epoch, entry)| {
        let tag = if entry.decided { "decided" } else { "open" };
        let voters = joined(&entry.voters, "+", |k| (k[0] - 0x80).to_string());
        format!("{epoch}[{tag}]{voters}")
    });
    [selected.to_string(), or_dash(signatures), or_dash(votes)]
}

fn refused(error: BridgeMachineError) -> String {
    match error {
        BridgeMachineError::AmountOutOfRange(word) => format!("0x154:{word}"),
        error => format!("{:#x}", error.discriminant().unwrap()),
    }
}

fn step(
    state: &mut Bridge2State,
    history: &BTreeMap<u64, ValidatorSetSnapshot>,
    selected: &mut u64,
    text: &str,
) -> String {
    let words: Vec<&str> = text.split(' ').collect();
    let number = |index: usize| words[index].parse::<u64>().unwrap();
    match words[0] {
        "round" => match state.open_signature_round(number(1)) {
            Ok(()) => "ok".into(),
            Err(error) => refused(error),
        },
        "sign" => {
            let voter = address(number(1));
            let epoch = number(2);
            let members: BTreeSet<_> = parse_members(words[3]).into_iter().collect();
            let proposed = ValidatorSetUpdate { epoch, members };
            let signature = [number(4) as u8; 65];
            let recovered = number(5);
            let mut recoveries = 0usize;
            let result = match history.get(selected) {
                None => Err(BridgeMachineError::MissingEpoch(*selected)),
                Some(valset) => {
                    let recorded = history.get(&epoch).map(|s| s.update().unwrap());
                    let expected_payload =
                        proposed.request().to_agent_payload(state.chain, &state.bridge_contract);
                    state.sign_validator_set_update(
                        voter,
                        &proposed,
                        signature,
                        valset,
                        recorded.as_ref(),
                        |payload, given| {
                            assert_eq!(payload, &expected_payload);
                            assert_eq!(*given, signature);
                            recoveries += 1;
                            (recovered != 0).then(|| address(recovered))
                        },
                    )
                }
            };
            let status = result.map_or_else(refused, |_| "ok".into());
            format!("{status}/{recoveries}")
        }
        "final" => {
            let voter = address(number(1));
            let epoch = number(2);
            let members: BTreeSet<_> = parse_members(words[3]).into_iter().collect();
            let proposed = ValidatorSetUpdate { epoch, members };
            let result = match history.get(selected) {
                None => Err(BridgeMachineError::MissingEpoch(*selected)),
                Some(valset) => {
                    let recorded = history.get(&epoch).map(|s| s.update().unwrap());
                    state.vote_validator_set_finalized(voter, &proposed, valset, recorded.as_ref())
                }
            };
            match result {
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
fn every_interpreted_validator_set_step_is_reproduced() {
    let mut state = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
    let mut history = BTreeMap::new();
    let mut selected = 0u64;
    let (mut scenario, mut scenarios, mut rows) = ("", 0usize, 0usize);
    for line in ORACLE.lines().skip(1) {
        let cells: Vec<&str> = line.split('\t').collect();
        assert_eq!(cells.len(), 8, "{line}");
        if cells[0] != scenario {
            scenario = cells[0];
            scenarios += 1;
            state = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
            history = parse_history(cells[1]);
            selected = cells[2].parse().unwrap();
        }
        let result = step(&mut state, &history, &mut selected, cells[3]);
        assert_eq!(result, cells[4], "{line}");
        let after = state_text(&state, selected);
        assert_eq!(after.as_slice(), &cells[5..8], "{line}");
        rows += 1;
    }
    assert_eq!((scenarios, rows), (63, 1336));
}

#[test]
fn update_validator_set_inner_hashes_match_0x4526230() {
    let mut rows = 0usize;
    for line in REQUESTS.lines().skip(1) {
        let cells: Vec<&str> = line.split('\t').collect();
        assert_eq!(cells.len(), 3, "{line}");
        let members: BTreeSet<_> = parse_members(cells[0]).into_iter().collect();
        let epoch: u64 = cells[1].parse().unwrap();
        let update = ValidatorSetUpdate { epoch, members };
        let digest = update.request().inner_hash();
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, cells[2], "{line}");
        rows += 1;
    }
    assert_eq!(rows, 6);
}

/// `cmp rax, 0x897; ja` at `0x368e926` (`sign_validator_set_update`) and `0x368c025`
/// (`vote_validator_set_finalized`). `verify.py` checks the same boundary in the target code with
/// the immediate patched to 3.
#[test]
fn a_voter_has_a_bounded_number_of_open_validator_set_rounds() {
    let set = ValidatorSetSnapshot {
        epoch: 7,
        validators: [1usize, 2, 3]
            .map(|i| ValidatorStake {
                key: key(i),
                hot_address: address(i as u64),
                cold_address: address((i + 10) as u64),
                power: 100,
            })
            .into(),
    };
    let update_for = |epoch| {
        let mut s = set.clone();
        s.epoch = epoch;
        s.update().unwrap()
    };
    let full = OUTSTANDING_VOTE_LIMIT + 1;

    // 1. sign_validator_set_update (0x368e926)
    let mut state = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
    for i in 1..=full {
        let u = update_for(7 + i);
        state
            .sign_validator_set_update(address(1), &u, [0x51; 65], &set, Some(&u), |_, _| {
                Some(address(1))
            })
            .unwrap();
        assert_eq!(state.validator_set_signatures.len() as u64, i);
    }
    let extra = update_for(7 + full + 1);
    state
        .sign_validator_set_update(address(1), &extra, [0x51; 65], &set, Some(&extra), |_, _| {
            Some(address(1))
        })
        .unwrap();
    assert_eq!(state.validator_set_signatures.len() as u64, full);
    // A round somebody else opened does not count against voter 1's new-round limit.
    state
        .sign_validator_set_update(address(2), &extra, [0x52; 65], &set, Some(&extra), |_, _| {
            Some(address(2))
        })
        .unwrap();
    assert_eq!(state.validator_set_signatures.len() as u64, full + 1);
    // Deciding epoch 8 frees one slot for voter 1.
    let first = update_for(8);
    for v in [2u64, 3] {
        state
            .sign_validator_set_update(address(v), &first, [0x50 + v as u8; 65], &set, Some(&first), |_, _| {
                Some(address(v))
            })
            .unwrap();
    }
    assert!(state.validator_set_signatures[&8].decided);
    let freed = update_for(7 + full + 2);
    state
        .sign_validator_set_update(address(1), &freed, [0x51; 65], &set, Some(&freed), |_, _| {
            Some(address(1))
        })
        .unwrap();
    assert_eq!(state.validator_set_signatures.len() as u64, full + 2);

    // 2. vote_validator_set_finalized (0x368c025)
    let mut state = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
    for i in 1..=full {
        let u = update_for(7 + i);
        state.vote_validator_set_finalized(address(1), &u, &set, Some(&u)).unwrap();
        assert_eq!(state.validator_set_finalized_votes.len() as u64, i);
    }
    state.vote_validator_set_finalized(address(1), &extra, &set, Some(&extra)).unwrap();
    assert_eq!(state.validator_set_finalized_votes.len() as u64, full);
    state.vote_validator_set_finalized(address(2), &extra, &set, Some(&extra)).unwrap();
    assert_eq!(state.validator_set_finalized_votes.len() as u64, full + 1);
    for v in [2u64, 3] {
        state.vote_validator_set_finalized(address(v), &first, &set, Some(&first)).unwrap();
    }
    assert!(state.validator_set_finalized_votes[&8].decided);
    state.vote_validator_set_finalized(address(1), &freed, &set, Some(&freed)).unwrap();
    assert_eq!(state.validator_set_finalized_votes.len() as u64, full + 2);
}
