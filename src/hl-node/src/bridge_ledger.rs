//! Bridge balance, votes, signatures and finished events as rows of the local
//! ledger encoding. The order of fields follows #115 `Bridge2` where it has
//! them; the format does not.

use std::collections::{BTreeMap, BTreeSet};

use bridge::deposit_votes::{DepositEntry, DepositVoters};
use bridge::dvs::DvsValue;
use bridge::{
    Bridge2State, BridgeRequest, BridgeRequestKey, BridgeTime, DepositVotePayload, EpochVotes,
    EthEventId, EthEventKey, FinishedDeposit, Node115BridgeEvent, PendingWithdrawal, SignatureRound,
    ValidatorKey, canonical_bridge2_address,
    machine::DEFAULT_DVPD,
};
use global_constants::ChainName;

use crate::ledgers::{put, take};

type Address = [u8; 20];
type Time = (i32, (u32, u32));
/// Block, time word and event tag, then log index and transaction hash.
type EventRow = ((u64, (u64, u8)), (u64, [u8; 32]));
type Key = (Address, u64);
type Signatures = Vec<(ValidatorKey, [u8; 65])>;
type ValidatorVoters = Vec<ValidatorKey>;
type Members = Vec<Address>;
/// A withdrawal and its voters per transaction hash.
type FinalizedRow = (Key, Vec<([u8; 32], ValidatorVoters)>);
/// Event, the decided report if any, and the validators and members per report.
type EntryRow = (EventRow, (Vec<Key>, Vec<(Key, (ValidatorVoters, Members))>));
/// A time and the finished deposit that waits since then for its statistics.
type QueueRow = (Time, EventRow);
/// A member with its `nv` and `ne`, then its `ms`.
type StatsRow = (Address, ((u64, u64), Option<Time>));

pub(crate) fn empty(chain: ChainName) -> Bridge2State {
    Bridge2State::new(chain, canonical_bridge2_address(chain).unwrap_or([0; 20]))
}

fn time(value: &BridgeTime) -> Time {
    (value.days_or_signed, (value.secs, value.nanos))
}

fn bridge_time((days, (secs, nanos)): Time) -> BridgeTime {
    BridgeTime::new(days, secs, nanos)
}

fn key(value: &BridgeRequestKey) -> Key {
    (value.address, value.word)
}

fn request_key((address, word): Key) -> BridgeRequestKey {
    BridgeRequestKey { address, word }
}

fn event_row(e: &EthEventKey) -> EventRow {
    ((e.block_number, (e.t, e.event_tag)), (e.log_index, e.tx_hash))
}

fn event_key(((block_number, (t, event_tag)), (log_index, tx_hash)): EventRow) -> EthEventKey {
    EthEventKey { block_number, t, event_tag, log_index, tx_hash }
}

/// Only deposits are voted on, so any other event is a damaged file.
fn deposit_event(row: EventRow) -> Result<EthEventKey, String> {
    let event = event_key(row);
    if event.event_tag != Node115BridgeEvent::Deposit.tag() {
        return Err("bridge event is not a deposit".into());
    }
    Ok(event)
}

fn report(payload: &DepositVotePayload) -> Key {
    (payload.user, payload.usd)
}

fn payload((user, usd): Key) -> DepositVotePayload {
    DepositVotePayload { user, usd }
}

fn signatures(map: &BTreeMap<ValidatorKey, [u8; 65]>) -> Signatures {
    map.iter().map(|(user, sig)| (*user, *sig)).collect()
}

fn voters<const N: usize>(set: &BTreeSet<[u8; N]>) -> Vec<[u8; N]> {
    set.iter().copied().collect()
}

/// All zero bytes when nothing has happened on the bridge.
pub(crate) fn encode(state: &Bridge2State) -> Vec<u8> {
    let mut out = Vec::new();
    let votes = &state.eth_id_to_deposit_votes;
    put(
        &mut out,
        votes
            .entries
            .iter()
            .map(|(event, entry)| {
                let reports = entry.votes.iter();
                let reports = reports
                    .map(|(p, by)| (report(p), (voters(&by.validators), voters(&by.members))));
                let decided = entry.decided.iter().map(report).collect();
                (event_row(event), (decided, reports.collect()))
            })
            .collect::<Vec<EntryRow>>(),
    );
    put(&mut out, votes.member_fraction.to_bits());
    put(
        &mut out,
        state
            .finished_deposits_data
            .iter()
            .map(|(event, d)| (event_row(event), (report(&d.payload), time(&d.finalized_time))))
            .collect::<Vec<_>>(),
    );
    put(
        &mut out,
        // The user, nonce and signed payload follow from the rest.
        state
            .pending_withdrawals
            .iter()
            .map(|(k, w)| (key(k), ((w.destination, w.usd), w.signed)))
            .collect::<Vec<_>>(),
    );
    put(
        &mut out,
        state
            .withdrawal_signatures
            .iter()
            .map(|(k, sigs)| (key(k), signatures(sigs)))
            .collect::<Vec<_>>(),
    );
    put(
        &mut out,
        state
            .withdrawal_finalized_votes
            .iter()
            .map(|(k, by)| (key(k), by.iter().map(|(hash, by)| (*hash, voters(by))).collect()))
            .collect::<Vec<FinalizedRow>>(),
    );
    put(
        &mut out,
        state
            .finished_withdrawal_to_time
            .iter()
            .map(|(k, at)| (key(k), time(at)))
            .collect::<Vec<_>>(),
    );
    put(
        &mut out,
        state
            .validator_set_signatures
            .iter()
            .map(|(epoch, round)| (*epoch, (round.decided, signatures(&round.signatures))))
            .collect::<Vec<_>>(),
    );
    put(
        &mut out,
        state
            .validator_set_finalized_votes
            .iter()
            .map(|(epoch, entry)| (*epoch, (entry.decided, voters(&entry.voters))))
            .collect::<Vec<_>>(),
    );
    put(&mut out, (state.bal, state.last_pruned_deposit_block_number));
    put(&mut out, u32::from(state.oaw));
    out
}

pub(crate) fn decode(chain: ChainName, input: &mut &[u8]) -> Result<Bridge2State, String> {
    let mut state = empty(chain);
    for (event, (decided, reports)) in take::<Vec<EntryRow>>(input)? {
        let votes = reports.into_iter().map(|(paid, (validators, members))| {
            let validators = validators.into_iter().collect();
            (payload(paid), DepositVoters { validators, members: members.into_iter().collect() })
        });
        let entry =
            DepositEntry { decided: decided.into_iter().map(payload).next(), votes: votes.collect() };
        state.eth_id_to_deposit_votes.entries.insert(deposit_event(event)?, entry);
    }
    state.eth_id_to_deposit_votes.member_fraction = f64::from_bits(take(input)?);
    for (event, (paid, at)) in take::<Vec<(EventRow, (Key, Time))>>(input)? {
        let deposit = FinishedDeposit { payload: payload(paid), finalized_time: bridge_time(at) };
        state.finished_deposits_data.insert(deposit_event(event)?, deposit);
    }
    for ((user, nonce), ((destination, usd), signed)) in take::<Vec<(Key, (Key, bool))>>(input)? {
        let request = BridgeRequest::RequestWithdrawal { user, destination, usd, nonce };
        let agent_payload = request.to_agent_payload(chain, &state.bridge_contract);
        state.pending_withdrawals.insert(
            request_key((user, nonce)),
            PendingWithdrawal { user, destination, usd, nonce, agent_payload, signed },
        );
    }
    state.withdrawal_signatures = take::<Vec<(Key, Signatures)>>(input)?
        .into_iter()
        .map(|(k, sigs)| (request_key(k), sigs.into_iter().collect()))
        .collect();
    state.withdrawal_finalized_votes = take::<Vec<FinalizedRow>>(input)?
        .into_iter()
        .map(|(k, by)| {
            let by = by.into_iter().map(|(hash, by)| (hash, by.into_iter().collect()));
            (request_key(k), by.collect())
        })
        .collect();
    state.finished_withdrawal_to_time = take::<Vec<(Key, Time)>>(input)?
        .into_iter()
        .map(|(k, at)| (request_key(k), bridge_time(at)))
        .collect();
    state.validator_set_signatures = take::<Vec<(u64, (bool, Signatures))>>(input)?
        .into_iter()
        .map(|(epoch, (decided, sigs))| {
            (epoch, SignatureRound { decided, signatures: sigs.into_iter().collect() })
        })
        .collect();
    state.validator_set_finalized_votes = take::<Vec<(u64, (bool, ValidatorVoters))>>(input)?
        .into_iter()
        .map(|(epoch, (decided, by))| {
            (epoch, EpochVotes { decided, voters: by.into_iter().collect() })
        })
        .collect();
    (state.bal, state.last_pruned_deposit_block_number) = take(input)?;
    state.oaw = take::<u32>(input)? != 0;
    Ok(state)
}

/// Stored for a `dvpd` of zero. A vote cannot set a negative number (`0x154`).
const VOTED_ZERO: u64 = (-1.0f64).to_bits();

/// The bits of `dvpd` as stored. A section without values must be zero bytes, and a new state has
/// 10 seconds, so zero bits mean those.
fn stored_dvpd(dvpd: f64) -> u64 {
    const DEFAULT: u64 = DEFAULT_DVPD.to_bits();
    match dvpd.to_bits() {
        DEFAULT => 0,
        0 => VOTED_ZERO,
        other => other,
    }
}

/// The `dvpd` of [`stored_dvpd`]. The default itself is never written. A file that has it comes
/// from another version, in which zero bits need not have meant 10 seconds.
fn read_dvpd(bits: u64) -> Result<f64, String> {
    match bits {
        0 => Ok(DEFAULT_DVPD),
        VOTED_ZERO => Ok(0.0),
        other if other == DEFAULT_DVPD.to_bits() => Err("bridge dvpd is stored by another version".into()),
        other => Ok(f64::from_bits(other)),
    }
}

/// The members of `Bridge2` for the statistics of deposit votes: `dvp`, `dvpd`, `hsc.i`, `dvs`
/// and `lfd`. All zero bytes when none is set, see [`stored_dvpd`].
pub(crate) fn encode_statistics(state: &Bridge2State) -> Vec<u8> {
    let mut out = Vec::new();
    let queue = state.dvp.iter().map(|(at, event)| (time(at), event_row(&EthEventKey::from(event))));
    put(&mut out, queue.collect::<Vec<QueueRow>>());
    put(&mut out, (stored_dvpd(state.dvpd), state.eth_id_to_deposit_votes.hsc_i.to_bits()));
    let stats = state.dvs.iter().map(|(user, v)| (*user, ((v.nv, v.ne), v.ms.as_ref().map(time))));
    put(&mut out, stats.collect::<Vec<StatsRow>>());
    put(&mut out, state.lfd.as_ref().map(time));
    out
}

pub(crate) fn decode_statistics(state: &mut Bridge2State, input: &mut &[u8]) -> Result<(), String> {
    for (at, event) in take::<Vec<QueueRow>>(input)? {
        let EthEventKey { block_number, t, log_index, tx_hash, .. } = deposit_event(event)?;
        let event_type = Node115BridgeEvent::Deposit;
        state.dvp.push_back((bridge_time(at), EthEventId { block_number, t, event_type, log_index, tx_hash }));
    }
    let (dvpd, hsc_i): (u64, u64) = take(input)?;
    state.dvpd = read_dvpd(dvpd)?;
    state.eth_id_to_deposit_votes.hsc_i = f64::from_bits(hsc_i);
    for (user, ((nv, ne), ms)) in take::<Vec<StatsRow>>(input)? {
        state.dvs.insert(user, DvsValue { nv, ne, ms: ms.map(bridge_time) });
    }
    state.lfd = take::<Option<Time>>(input)?.map(bridge_time);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bridge::dvp::encode_dvp_msgpack;

    // RE-011-i3917-bridge-absent-members. A stored zero is a state from before the member, which
    // gets the 10 seconds of #115. A voted zero is another value and must survive.
    #[test]
    fn stored_dvpd_keeps_every_value_and_reads_an_absent_one_as_ten_seconds() {
        let new = empty(ChainName::Testnet);
        let blank = vec![0; encode_statistics(&new).len()];
        assert_eq!(encode_statistics(&new), blank);
        for dvpd in [10.0, 0.0, -0.0, 1.5, 86_401.0, f64::INFINITY] {
            let state = Bridge2State { dvpd, ..new.clone() };
            let bytes = encode_statistics(&state);
            assert_eq!(bytes == blank, dvpd == 10.0);
            let mut read = Bridge2State { dvpd: 3.0, ..new.clone() };
            decode_statistics(&mut read, &mut bytes.as_slice()).unwrap();
            assert_eq!(read.dvpd.to_bits(), dvpd.to_bits());
        }
        // The earlier format wrote a voted 10 as it is. That
        // file is refused, not read as zero.
        let state = Bridge2State { dvpd: 1.5, ..new.clone() };
        let mut old = encode_statistics(&state);
        let at = old.windows(8).position(|bits| bits == 1.5f64.to_bits().to_le_bytes()).unwrap();
        old[at..at + 8].copy_from_slice(&10.0f64.to_bits().to_le_bytes());
        let mut read = new.clone();
        assert_eq!(decode_statistics(&mut read, &mut old.as_slice()).unwrap_err(), "bridge dvpd is stored by another version");
    }

    // RE-011-i3917-pair23-A-bridge-votes. The finished map is empty after pruning, but
    // the local statistics tail must retain the six pending events in completion order.
    #[test]
    fn queue_after_prune_and_recheck_preserves_the_interpreted_bytes() {
        let chain = ChainName::Testnet;
        let mut state = empty(chain);
        assert!(encode_statistics(&state).iter().all(|&byte| byte == 0));
        state.last_pruned_deposit_block_number = 103;
        state.bal = 17_000_000;
        for (block_number, log_index, tick) in [
            (100, 3, 5), (99, 1, 9), (100, 1, 9), (101, 1, 9), (102, 2, 11), (103, 3, 12),
        ] {
            let event = EthEventId {
                block_number,
                t: 1000 + log_index,
                event_type: Node115BridgeEvent::Deposit,
                log_index,
                tx_hash: [(block_number + log_index) as u8; 32],
            };
            let at = BridgeTime::new(16_581_574, 3600 + tick, tick * 1001);
            state.dvp.push_back((at, event));
        }
        let mut restored = decode(chain, &mut encode(&state).as_slice()).unwrap();
        assert!(restored.dvp.is_empty());
        let bytes = encode_statistics(&state);
        let mut input = bytes.as_slice();
        decode_statistics(&mut restored, &mut input).unwrap();
        assert!(input.is_empty());
        assert_eq!(restored, state);

        let oracle = include_str!("../../../research/work-items/RE-011-i3917-pair23-A-bridge-votes/queue.hex");
        assert_eq!(oracle.lines().count(), 2);
        for (named, expected) in [false, true].into_iter().zip(oracle.lines()) {
            let mut output = Vec::new();
            encode_dvp_msgpack(&restored.dvp, named, &mut output).unwrap();
            let hex: String = output.iter().map(|byte| format!("{byte:02x}")).collect();
            assert_eq!(hex, expected);
        }
        state.dvp.back_mut().unwrap().1.event_type = Node115BridgeEvent::FinalizedWithdrawal;
        assert!(decode_statistics(&mut empty(chain), &mut encode_statistics(&state).as_slice()).is_err());
        assert!(decode_statistics(&mut empty(chain), &mut &bytes[..bytes.len() - 1]).is_err());
    }
}
