// SPDX-License-Identifier: MIT
use bridge::{
    stats, Bridge2State, BridgeMachineError, BridgeTime, DepositElectorate, DepositOutcome,
    DepositVotePayload, DepositVoter, EthEventId, EthEventKey, Node115BridgeEvent,
    ValidatorSetSnapshot, ValidatorStake, BRIDGE2_MAINNET_ADDRESS,
};
use chrono::{NaiveDate, NaiveDateTime, TimeDelta};
use global_constants::ChainName;
use std::{
    collections::BTreeSet,
    io::{self, BufRead},
    time::Duration,
};

fn vote(
    state: &mut Bridge2State,
    voter: DepositVoter,
    id: &EthEventId,
    report: &DepositVotePayload,
    now: BridgeTime,
    electorate: DepositElectorate,
) -> Result<DepositOutcome, BridgeMachineError> {
    let outcome = state.vote_eth_deposit(voter, id, report, now, electorate)?;
    // 44d68bf..44d6918 precedes the credit minimum test.
    if matches!(outcome, DepositOutcome::Finished { .. }) {
        state.dvp.push_back((now, *id));
    }
    Ok(outcome)
}

fn datetime(t: BridgeTime) -> NaiveDateTime {
    NaiveDate::from_yo_opt(
        t.days_or_signed >> 13,
        ((t.days_or_signed >> 4) & 511) as u32,
    )
    .unwrap()
    .and_hms_nano_opt(t.secs / 3600, t.secs / 60 % 60, t.secs % 60, t.nanos)
    .unwrap()
}

// Inputs are valid packed chrono timestamps. Only the head can unblock this queue.
fn settle(
    state: &mut Bridge2State,
    now: BridgeTime,
    members: &BTreeSet<[u8; 20]>,
    counters: &mut impl stats::BridgeStatsContext,
) {
    let queue = &mut state.dvp;
    let entries = &mut state.eth_id_to_deposit_votes.entries;
    let delay = state.dvpd;
    stats::update_deposit_validator_stats(
        &mut state.dvs,
        &mut state.lfd,
        members,
        counters,
        || {
            let front = queue.front()?;
            let nanos = Duration::try_from_secs_f64(delay)
                .unwrap_or_default()
                .as_nanos();
            let offset = TimeDelta::nanoseconds(nanos.min(i64::MAX as u128) as i64);
            let deadline = datetime(front.0)
                .checked_add_signed(offset)
                .unwrap_or(NaiveDateTime::MAX);
            if datetime(now) < deadline {
                None
            } else {
                queue.pop_front()
            }
        },
        |id| {
            // In this path every queued id came from a decided deposit.
            let mut entry = entries.remove(&EthEventKey::from(id))?;
            let winner = entry.decided?;
            Some(entry.votes.remove(&winner)?.members)
        },
    );
}

fn time(t: BridgeTime) -> String {
    format!("{}/{}/{}", t.days_or_signed, t.secs, t.nanos)
}
fn optional(t: Option<BridgeTime>) -> String {
    t.map(time).unwrap_or_else(|| "-".into())
}
fn main() {
    let mut state = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
    let validators = ValidatorSetSnapshot {
        epoch: 7,
        validators: vec![ValidatorStake {
            key: [0x81; 32],
            hot_address: [1; 20],
            cold_address: [2; 20],
            power: 1,
        }],
    };
    let members = BTreeSet::from([[33; 20], [34; 20]]);
    let mut counters = stats::ValidatorCounterMap::new();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let op = fields.next().unwrap();
        let mut next = || fields.next().unwrap().parse::<u64>().unwrap();
        let now = BridgeTime::new(next() as i32, next() as u32, next() as u32);
        let result = if op == "tick" {
            state.dvpd = fields.next().unwrap().parse().unwrap();
            settle(&mut state, now, &members, &mut counters);
            "tick".into()
        } else {
            let who = next() as u8;
            let voter = if op == "V" {
                DepositVoter::Validator([who; 20])
            } else {
                DepositVoter::Member([who; 20])
            };
            let id = EthEventId {
                block_number: next(),
                t: next(),
                log_index: next(),
                tx_hash: [next() as u8; 32],
                event_type: Node115BridgeEvent::Deposit,
            };
            let report = DepositVotePayload {
                usd: next(),
                user: [66; 20],
            };
            match vote(
                &mut state,
                voter,
                &id,
                &report,
                now,
                DepositElectorate {
                    validators: &validators,
                    members: &members,
                },
            ) {
                Ok(DepositOutcome::Recorded) => "record".into(),
                Ok(DepositOutcome::Finished { credited }) => {
                    format!("finish{}", u8::from(credited))
                }
                Err(e) => format!("{:#x}", e.discriminant().unwrap()),
            }
        };
        let queue = state
            .dvp
            .iter()
            .map(|(t, e)| {
                assert_eq!(e.tx_hash, [e.tx_hash[0]; 32]);
                format!(
                    "{}:{}:{}:{}:{}@{}",
                    e.block_number,
                    e.t,
                    e.log_index,
                    e.tx_hash[0],
                    e.event_type.tag(),
                    time(*t)
                )
            })
            .collect::<Vec<_>>();
        let stats = state
            .dvs
            .iter()
            .map(|(a, v)| format!("{}:{}/{}@{}", a[0], v.nv, v.ne, optional(v.ms)))
            .collect::<Vec<_>>();
        let active = state
            .eth_id_to_deposit_votes
            .entries
            .keys()
            .map(|e| e.log_index.to_string())
            .collect::<Vec<_>>();
        println!(
            "{} bal={} finished={} active=[{}] queue=[{}] last={} stats=[{}]",
            result,
            state.bal,
            state.finished_deposits_data.len(),
            active.join(","),
            queue.join(","),
            optional(state.lfd),
            stats.join(",")
        );
    }
}
