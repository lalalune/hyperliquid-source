//! The validators that sign for the L1, and their votes on bridge deposits.
//!
//! This is the set at `+0x3f08` of the exchange in #115, not the stakes of
//! `c_staking`. The rules are those of `snapshot_publication` and of
//! `bridge::deposit_votes`. The credit of a deposit is `0x2c00e90`.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use action_wire::Address;
use action_wire::replay::BlockClock;
use action_wire::user::nested::{DepositVote, EthEvent, NestedAction};
use bridge::{
    Bridge2State, BridgeTime, DepositElectorate, DepositOutcome, DepositVotePayload, DepositVoter,
    EthEventId, Node115BridgeEvent, ValidatorSetSnapshot, ValidatorSetUpdate, ValidatorStake,
};
use clearinghouse::spot_clearinghouse::SpotClearinghouse;
use exchange::orchestrator::PerpDexClearinghouse;
use global_constants::ChainName;
use node115_staking::{EpochSnapshot, ValidatorEntry};
use node115_staking::snapshot_publication::{Member, Members, Moment, Snapshot, Store};

use crate::ledgers::{put, take};

const TAG_MISSING_EPOCH: u16 = 0x9b;

/// What a snapshot of #115 holds for a validator besides its key and its
/// signer. The 0x48-byte value is `ValidatorState` (field names from its
/// writer `0x276c9d0`): `delegations` at `+0x00`, `hot_user` at `+0x20`
/// ([`Member::signer`]) and `cold_user` at `+0x34`.
pub type ValidatorStore = Store<Profile>;

/// The rest of a validator row of a snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Profile {
    /// `cold_user`, `+0x34`: the second address of a row of `0x36c7b30`,
    /// which the bridge contract is told.
    pub cold: Address,
    /// `delegations`, `+0x00`: the stake of each delegator (0x20-byte rows:
    /// address, u64).
    pub stakes: BTreeMap<Address, u64>,
}

impl Profile {
    /// `0x4351de0`, called by the stake rows `0x3dd9480` of the quorum and by
    /// the set `0x36c7b30`: the sum saturates.
    pub fn power(&self) -> u64 {
        self.stakes.values().fold(0, |total, &stake| total.saturating_add(stake))
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct L1Validators {
    /// Blocks take no vote on a deposit without it.
    pub store: Option<ValidatorStore>,
    /// `+0xdb8`, who may send `l1ValidatorVoteBridgeDeposit`.
    pub members: BTreeSet<Address>,
    /// The users whose row at `+0x968` has the byte at `+0x3e` set. A deposit
    /// made their account, and they pay the fee for a new account with their
    /// first send.
    pub unpaid: BTreeSet<Address>,
}

type MomentRow = (i32, (u32, u32));
type MemberRow = ([u8; 32], (Address, (Address, Vec<(Address, u64)>)));
type StoreRow =
    ((Vec<MemberRow>, MomentRow), ((u64, (u64, u64)), Vec<(u64, (Vec<MemberRow>, MomentRow))>));

fn member_rows(members: &Members<Profile>) -> Vec<MemberRow> {
    let row = |(key, member): (&[u8; 32], &Member<Profile>)| {
        let Profile { cold, stakes } = &member.other;
        (*key, (member.signer, (*cold, stakes.iter().map(|(a, s)| (*a, *s)).collect())))
    };
    members.iter().map(row).collect()
}

fn members(rows: Vec<MemberRow>) -> Members<Profile> {
    let member = |(key, (signer, (cold, stakes))): MemberRow| {
        let other = Profile { cold, stakes: stakes.into_iter().collect() };
        (key, Member { signer, other })
    };
    rows.into_iter().map(member).collect()
}

fn moment_row(moment: Moment) -> MomentRow {
    (moment.packed_date, (moment.seconds, moment.nanos))
}

fn moment((packed_date, (seconds, nanos)): MomentRow) -> Moment {
    Moment { packed_date, seconds, nanos }
}

impl L1Validators {
    /// All zero bytes for the default.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put(
            &mut out,
            self.store.as_ref().map(|store| -> StoreRow {
                let history = store.history.iter().map(|(epoch, snapshot)| {
                    (*epoch, (member_rows(&snapshot.members), moment_row(snapshot.moment)))
                });
                (
                    (member_rows(&store.active), moment_row(store.moment)),
                    (
                        (store.period.get(), (store.selected_epoch, store.next_epoch)),
                        history.collect(),
                    ),
                )
            }),
        );
        put(&mut out, self.members.iter().copied().collect::<Vec<_>>());
        put(&mut out, self.unpaid.iter().copied().collect::<Vec<_>>());
        out
    }

    /// The maps put rows in order, so others are refused as not canonical.
    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, String> {
        let store = match take::<Option<StoreRow>>(input)? {
            None => None,
            Some(((active, at), ((period, (selected_epoch, next_epoch)), history))) => Some(Store {
                history: history
                    .into_iter()
                    .map(|(epoch, (rows, at))| {
                        (epoch, Snapshot { members: members(rows), moment: moment(at) })
                    })
                    .collect::<BTreeMap<_, _>>(),
                active: members(active),
                moment: moment(at),
                period: NonZeroU64::new(period).ok_or("validator epochs without a period")?,
                selected_epoch,
                next_epoch,
            }),
        };
        Ok(Self {
            store,
            members: take::<Vec<Address>>(input)?.into_iter().collect(),
            unpaid: take::<Vec<Address>>(input)?.into_iter().collect(),
        })
    }

    /// `0x2bdf8f0`, the first step of the begin-block work. After its first
    /// snapshot #115 also prepares a signature round for the bridge
    /// (`0x3688f90`), which is not done here.
    pub(crate) fn begin_block(&mut self, round: u64, chain: ChainName, clock: BlockClock) {
        if let Some(store) = &mut self.store {
            let BlockClock { date: packed_date, seconds, nanos } = clock;
            store.periodic_publish(round, chain as u8, Moment { packed_date, seconds, nanos });
        }
    }

    /// The validators of the selected epoch, if there is one, for the fees.
    pub(crate) fn epoch(&self) -> Option<EpochSnapshot> {
        let store = self.store.as_ref()?;
        let epoch = store.selected_epoch;
        let members = &store.history.get(&epoch)?.members;
        let entry = |(&key, member): (_, &Member<Profile>)| ValidatorEntry {
            key,
            signer: member.signer,
            // The staking crate's name for the address at `+0x34`, the second
            // address of a row of `0x36c7b30`.
            hot_address: member.other.cold,
            stake: member.other.power(),
        };
        Some(EpochSnapshot { epoch, entries: members.iter().map(entry).collect() })
    }

    /// The validators of the selected epoch.
    pub(crate) fn electorate(&self) -> Result<ValidatorSetSnapshot, u16> {
        let store = self.store.as_ref().ok_or(TAG_MISSING_EPOCH)?;
        let epoch = store.selected_epoch;
        let snapshot = store.history.get(&epoch).ok_or(TAG_MISSING_EPOCH)?;
        Ok(ValidatorSetSnapshot { epoch, validators: stakes(&snapshot.members) })
    }

    /// `0x36c7b30` (`l1/src/staking.rs:239`), which `0x44d69f0` and
    /// `0x44d7f10` call with the epoch of a proposed set: the rows (stake,
    /// signer, cold address) of that epoch. `Ok(None)` is its `0x9b`. Two
    /// validators with the same row make #115 panic
    /// (`assertion failed: profiles.insert(validator_profile)`, line 243),
    /// which is the error.
    pub(crate) fn recorded(&self, epoch: u64) -> Result<Option<ValidatorSetUpdate>, String> {
        let Some(snapshot) = self.store.as_ref().and_then(|store| store.history.get(&epoch)) else {
            return Ok(None);
        };
        let set = ValidatorSetSnapshot { epoch, validators: stakes(&snapshot.members) };
        set.update().map(Some).ok_or_else(|| "assertion failed: profiles.insert(validator_profile)".into())
    }
}

fn stakes(members: &Members<Profile>) -> Vec<ValidatorStake> {
    let stake = |(&key, member): (_, &Member<Profile>)| ValidatorStake {
        key,
        hot_address: member.signer,
        cold_address: member.other.cold,
        power: member.other.power(),
    };
    members.iter().map(stake).collect()
}

/// A vote of a validator (`0x283cc50`), or of a member (`0x285eb90`).
#[derive(Debug)]
pub(crate) struct Request {
    pub vote: DepositVote,
    pub by_member: bool,
}

impl Request {
    pub fn decode(action: &[u8]) -> Option<Self> {
        match NestedAction::decode(action)? {
            NestedAction::VoteEthDeposit(vote) => Some(Self { vote, by_member: false }),
            NestedAction::L1ValidatorVoteBridgeDeposit(vote) => Some(Self { vote, by_member: true }),
            _ => None,
        }
    }
}

fn event(event: EthEvent) -> Node115BridgeEvent {
    match event {
        EthEvent::Deposit => Node115BridgeEvent::Deposit,
        EthEvent::InvalidatedWithdrawal => Node115BridgeEvent::InvalidatedWithdrawal,
        EthEvent::RequestedWithdrawal => Node115BridgeEvent::RequestedWithdrawal,
        EthEvent::FinalizedWithdrawal => Node115BridgeEvent::FinalizedWithdrawal,
        EthEvent::FinalizedValidatorSetUpdate => Node115BridgeEvent::FinalizedValidatorSetUpdate,
        EthEvent::RequestedValidatorSetUpdateEvent => {
            Node115BridgeEvent::RequestedValidatorSetUpdateEvent
        }
    }
}

/// Record a vote, and credit the deposit if it decides it. The error is a #115
/// tag.
pub(crate) fn vote(
    validators: &mut L1Validators,
    bridge: &mut Bridge2State,
    house: &mut PerpDexClearinghouse,
    spot: &SpotClearinghouse,
    now: BlockClock,
    signer: Address,
    Request { vote, by_member }: Request,
) -> Result<(), u16> {
    let voter =
        if by_member { DepositVoter::Member(signer) } else { DepositVoter::Validator(signer) };
    // Without the epoch, the vote of a member cannot reach a quorum.
    let set = match validators.electorate() {
        Err(_) if by_member => ValidatorSetSnapshot { epoch: 0, validators: Vec::new() },
        set => set?,
    };
    let DepositVote { user, usd, eth_id } = vote;
    let id = EthEventId {
        block_number: eth_id.b,
        t: eth_id.t,
        log_index: eth_id.i,
        tx_hash: eth_id.hash,
        event_type: event(eth_id.event),
    };
    let outcome = bridge
        .vote_eth_deposit(
            voter,
            &id,
            &DepositVotePayload { user, usd },
            BridgeTime::new(now.date, now.seconds, now.nanos),
            DepositElectorate { validators: &set, members: &validators.members },
        )
        .map_err(|error| error.discriminant().expect("every refusal of a vote has a tag"))?;
    if outcome != (DepositOutcome::Finished { credited: true }) {
        return Ok(());
    }
    let accounts = &mut house.funding.accounts;
    if !accounts.contains_key(&user) && !spot.user_states.contains_key(&user) {
        validators.unpaid.insert(user);
    }
    // The bridge takes no deposit above `0x0ccccccccccccccb`.
    let usd = i64::try_from(usd).expect("a deposit fits");
    let balance = &mut accounts.entry(user).or_default().cross_balance;
    *balance = balance.saturating_add(usd);
    Ok(())
}

#[cfg(test)]
impl L1Validators {
    pub(crate) fn sample() -> Self {
        let row = |n: u8, stakes| ([n; 32], ([n; 20], ([n.wrapping_add(100); 20], stakes)));
        let rows = |n: u8| members(vec![row(n, vec![([n; 20], n.into()), ([1; 20], 2)]), row(n + 1, vec![])]);
        let at = |seconds| Moment { packed_date: -180, seconds, nanos: 181 };
        let snapshot = |n, seconds| Snapshot { members: rows(n), moment: at(seconds) };
        let store = Store {
            history: [(182, snapshot(183, 184)), (185, snapshot(186, 187))].into(),
            active: rows(188),
            moment: at(189),
            period: NonZeroU64::new(190).unwrap(),
            selected_epoch: 182,
            next_epoch: 191,
        };
        Self { store: Some(store), members: [[192; 20]].into(), unpaid: [[193; 20], [194; 20]].into() }
    }
}
