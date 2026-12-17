//! Bridge balance, votes, signatures and finished events as rows of the local
//! ledger encoding. The order of fields follows #115 `Bridge2` where it has
//! them; the format does not.

use std::collections::{BTreeMap, BTreeSet};

use bridge::eth_event::EthEventId;
use bridge::{
    Bridge2State, BridgeRequest, BridgeRequestKey, BridgeTime, DepositVotePayload, EthEventKey,
    FinishedDepositRecord, Node115BridgeEvent, PendingWithdrawal, canonical_bridge2_address,
};
use global_constants::ChainName;

use crate::ledgers::{put, take};

type Address = [u8; 20];
type Time = (i32, (u32, u32));
/// Block, time word and event tag, then log index and transaction hash.
type EventRow = ((u64, (u64, u8)), (u64, [u8; 32]));
type Key = (Address, u64);
type Signatures = Vec<(Address, [u8; 65])>;
type Voters = Vec<Address>;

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

fn event_id(row: EventRow) -> Result<EthEventId, String> {
    let e = event_key(row);
    let event_type = event_types()
        .find(|event| event.tag() == e.event_tag)
        .ok_or("unknown bridge event")?;
    Ok(EthEventId {
        block_number: e.block_number,
        t: e.t,
        event_type,
        log_index: e.log_index,
        tx_hash: e.tx_hash,
    })
}

fn event_types() -> impl Iterator<Item = Node115BridgeEvent> {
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
}

fn signatures(map: &BTreeMap<Address, [u8; 65]>) -> Signatures {
    map.iter().map(|(user, sig)| (*user, *sig)).collect()
}

fn voters(set: &BTreeSet<Address>) -> Voters {
    set.iter().copied().collect()
}

/// All zero bytes when nothing has happened on the bridge.
pub(crate) fn encode(state: &Bridge2State) -> Vec<u8> {
    let mut out = Vec::new();
    put(
        &mut out,
        state
            .eth_id_to_deposit_votes
            .iter()
            .map(|(event, payloads)| {
                let payloads = payloads.iter().map(|(p, by)| ((p.user, p.usd), voters(by)));
                (event_row(event), payloads.collect())
            })
            .collect::<Vec<(EventRow, Vec<(Key, Voters)>)>>(),
    );
    put(
        &mut out,
        state
            .finished_deposits_data
            .iter()
            .map(|d| {
                let event = event_row(&EthEventKey::from(&d.eth_id));
                ((d.eth_block_number, event), (d.user, d.usd), time(&d.finalized_time))
            })
            .collect::<Vec<_>>(),
    );
    put(
        &mut out,
        // The user, nonce and signed payload follow from the rest.
        state
            .pending_withdrawals
            .iter()
            .map(|(k, w)| (key(k), (w.destination, w.usd)))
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
            .map(|(k, by)| (key(k), voters(by)))
            .collect::<Vec<_>>(),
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
            .map(|(epoch, sigs)| (*epoch, signatures(sigs)))
            .collect::<Vec<_>>(),
    );
    put(
        &mut out,
        state
            .validator_set_finalized_votes
            .iter()
            .map(|(epoch, by)| (*epoch, voters(by)))
            .collect::<Vec<_>>(),
    );
    put(&mut out, (state.bal, state.last_pruned_deposit_block_number));
    put(&mut out, (state.current_validator_epoch, state.oaw));
    out
}

pub(crate) fn decode(chain: ChainName, input: &mut &[u8]) -> Result<Bridge2State, String> {
    let mut state = empty(chain);
    state.eth_id_to_deposit_votes = take::<Vec<(EventRow, Vec<(Key, Voters)>)>>(input)?
        .into_iter()
        .map(|(event, payloads)| {
            let payloads = payloads.into_iter().map(|((user, usd), by)| {
                (DepositVotePayload { user, usd }, by.into_iter().collect())
            });
            (event_key(event), payloads.collect())
        })
        .collect();
    for ((eth_block_number, event), (user, usd), at) in
        take::<Vec<((u64, EventRow), Key, Time)>>(input)?
    {
        state.finished_deposits_data.push_back(FinishedDepositRecord {
            eth_block_number,
            eth_id: event_id(event)?,
            user,
            usd,
            finalized_time: bridge_time(at),
        });
    }
    for ((user, nonce), (destination, usd)) in take::<Vec<(Key, Key)>>(input)? {
        let request = BridgeRequest::RequestWithdrawal { user, destination, usd, nonce };
        let agent_payload = request.to_agent_payload(chain, &state.bridge_contract);
        state.pending_withdrawals.insert(
            request_key((user, nonce)),
            PendingWithdrawal { user, destination, usd, nonce, agent_payload },
        );
    }
    state.withdrawal_signatures = take::<Vec<(Key, Signatures)>>(input)?
        .into_iter()
        .map(|(k, sigs)| (request_key(k), sigs.into_iter().collect()))
        .collect();
    state.withdrawal_finalized_votes = take::<Vec<(Key, Voters)>>(input)?
        .into_iter()
        .map(|(k, by)| (request_key(k), by.into_iter().collect()))
        .collect();
    state.finished_withdrawal_to_time = take::<Vec<(Key, Time)>>(input)?
        .into_iter()
        .map(|(k, at)| (request_key(k), bridge_time(at)))
        .collect();
    state.validator_set_signatures = take::<Vec<(u64, Signatures)>>(input)?
        .into_iter()
        .map(|(epoch, sigs)| (epoch, sigs.into_iter().collect()))
        .collect();
    state.validator_set_finalized_votes = take::<Vec<(u64, Voters)>>(input)?
        .into_iter()
        .map(|(epoch, by)| (epoch, by.into_iter().collect()))
        .collect();
    (state.bal, state.last_pruned_deposit_block_number) = take(input)?;
    (state.current_validator_epoch, state.oaw) = take(input)?;
    Ok(state)
}
