//! RE-011-i3917-pair23-A-bridge-votes. Replay the same votes, prune and threshold recheck
//! as the #115 interpreter. Compare initialized fields only, excluding native padding.
use bridge::{
    dvp::encode_dvp_msgpack, Bridge2State, BridgeTime, DepositElectorate, DepositOutcome,
    DepositVotePayload, DepositVoter, EthEventId, EthEventKey, Node115BridgeEvent,
    ValidatorSetSnapshot, ValidatorStake, BRIDGE2_MAINNET_ADDRESS,
};
use global_constants::ChainName;
use std::collections::BTreeSet;

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-011-i3917-pair23-A-bridge-votes/oracle.tsv");
const ENCODED: &str =
    include_str!("../../../research/work-items/RE-011-i3917-pair23-A-bridge-votes/queue.hex");

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn event_bytes(event: EthEventKey) -> Vec<u8> {
    let mut bytes = event.block_number.to_le_bytes().to_vec();
    bytes.extend(event.t.to_le_bytes());
    bytes.extend(event.log_index.to_le_bytes());
    bytes.extend(event.tx_hash);
    bytes.push(event.event_tag);
    bytes
}

fn time_bytes(now: BridgeTime) -> Vec<u8> {
    let mut bytes = now.days_or_signed.to_le_bytes().to_vec();
    bytes.extend(now.secs.to_le_bytes());
    bytes.extend(now.nanos.to_le_bytes());
    bytes
}

fn joined(rows: impl Iterator<Item = String>) -> String {
    let text = rows.collect::<Vec<_>>().join(",");
    if text.is_empty() {
        "-".to_owned()
    } else {
        text
    }
}

#[test]
fn finish_after_pruning_then_serialize_the_queue() {
    let mut bridge = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
    bridge.eth_id_to_deposit_votes.member_fraction = 0.5;
    let validators = ValidatorSetSnapshot {
        epoch: 7,
        validators: vec![ValidatorStake {
            key: [0x81; 32],
            hot_address: [1; 20],
            cold_address: [0; 20],
            power: 100,
        }],
    };
    let members = BTreeSet::from([[33; 20]]);
    let electorate = DepositElectorate {
        validators: &validators,
        members: &members,
    };
    let mut mismatches = Vec::new();
    for (row, line) in ORACLE.lines().skip(1).enumerate() {
        let cells: Vec<_> = line.split('\t').collect();
        assert_eq!(cells.len(), 13);
        let word = |i: usize| cells[i].parse::<u64>().unwrap();
        let (block, index, usd) = (word(1), word(2), word(3));
        let now = BridgeTime::new(word(4) as i32, word(5) as u32, word(6) as u32);
        let event = EthEventId {
            block_number: block,
            t: 1000 + index,
            log_index: index,
            tx_hash: [(block + index) as u8; 32],
            event_type: Node115BridgeEvent::Deposit,
        };
        let result = match cells[0] {
            "prune" => {
                bridge.prune(now);
                "-".to_owned()
            }
            "recheck" | "reopen" => {
                if cells[0] == "reopen" {
                    // Inconsistent-state control. Only the tracker is reset, leaving the
                    // finished map occupied, so a recheck reaches 0x44d6680 again.
                    let entries = &mut bridge.eth_id_to_deposit_votes.entries;
                    entries.get_mut(&EthEventKey::from(&event)).unwrap().decided = None;
                }
                let decisions = bridge.set_deposit_member_fraction(0.0, now, electorate);
                joined(
                    decisions
                        .iter()
                        .filter(|d| d.2)
                        .map(|d| d.1.usd.to_string()),
                )
            }
            op @ ("V" | "M") => {
                let voter = if op == "V" {
                    DepositVoter::Validator([1; 20])
                } else {
                    DepositVoter::Member([33; 20])
                };
                let report = DepositVotePayload {
                    user: [66; 20],
                    usd,
                };
                let before = bridge.clone();
                match bridge.vote_eth_deposit(voter, &event, &report, now, electorate) {
                    Ok(DepositOutcome::Recorded) => "ok/-/-".to_owned(),
                    Ok(DepositOutcome::Finished { credited }) => {
                        format!("ok/{usd}:66/{}", u8::from(credited))
                    }
                    Err(error) => {
                        assert_eq!(bridge, before);
                        format!("{:#x}/-/-", error.discriminant().unwrap())
                    }
                }
            }
            op => panic!("unknown step {op}"),
        };
        let decisions = bridge
            .eth_id_to_deposit_votes
            .entries
            .values()
            .filter(|d| d.decided.is_some())
            .count();
        let finished = joined(bridge.finished_deposits_data.iter().map(|(key, deposit)| {
            let mut bytes = event_bytes(*key);
            bytes.extend(deposit.payload.usd.to_le_bytes());
            bytes.extend(time_bytes(deposit.finalized_time));
            bytes.extend(deposit.payload.user);
            hex(&bytes)
        }));
        let queue = joined(bridge.dvp.iter().map(|(time, event)| {
            let mut bytes = time_bytes(*time);
            bytes.extend(event_bytes(EthEventKey::from(event)));
            hex(&bytes)
        }));
        let actual = [
            result,
            bridge.bal.to_string(),
            bridge.last_pruned_deposit_block_number.to_string(),
            decisions.to_string(),
            finished,
            queue,
        ];
        let names = [
            "result",
            "balance",
            "cutoff",
            "decisions",
            "finished",
            "queue",
        ];
        for ((field, got), expected) in names.iter().zip(actual).zip(&cells[7..]) {
            if got != *expected {
                mismatches.push((row + 1, *field));
            }
        }
    }
    assert_eq!(ORACLE.lines().count(), 16);
    assert!(
        mismatches.is_empty(),
        "different from #115 at {mismatches:?}"
    );
    assert_eq!(ENCODED.lines().count(), 2);
    for (named, expected) in [false, true].into_iter().zip(ENCODED.lines()) {
        let mut bytes = Vec::new();
        encode_dvp_msgpack(&bridge.dvp, named, &mut bytes).unwrap();
        assert_eq!(hex(&bytes), expected);
    }
}
