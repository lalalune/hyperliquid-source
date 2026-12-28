//! `VoteGlobalAction` (action arm 20) for its choices `G`, the last height of
//! the chain, `Z`, a validator that is disabled or enabled again, `aa`, the
//! same for the IP of a node, `l`, the markets of the main DEX at their open
//! interest cap (`0x28cf7b7`), the bridge choices `ccc`, `fff`, `BB(L)` and
//! `BB(o)`, the USDC choices `BB(b)`, `BB(i)` and `BB(l)`, `EE` for failed ERC-20
//! transfers, `ee` for EVM enablement, `ii` for the contract request switch,
//! and `XX` (`0x28cdc9c`) for the trackers `d` and `v`.
//! Every other choice still refuses the block.
//!
//! The voters are the signers of the selected epoch, and an address of the list
//! of the chain (`0x2bf00f0`). More than two thirds of the stake decide. All but
//! `G` and `l` also need the vote of one address of the list (`0x2bf03e3`). The vote
//! that decides removes every open proposal and stores the height (`0x28cf27a`,
//! `0x2bee670`) or the value for the bridge (`0x28cd7a0`), also if the store
//! then refuses it, or the member of the set (`0x28cea5c`, `0x28cebcf`). The
//! evidence is in `research/work-items/RE-010-node115-exchange-global-vote`,
//! `RE-012-i11360-scheduled-freeze`, `RE-012-i3927-node-disabler-votes`,
//! `RE-011-i3917-bridge-switch-votes`, `RE-011-i3917-bridge-reserve-vote`,
//! `RE-010-i3919-cap-markets-vote` and `RE-009-i3923-hard-policy-vote-115`.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use action_wire::Address;
#[cfg(test)]
use action_wire::user::ContainerMode;
use action_wire::user::nested::global::{BbAddress, FffC, GlobalVote, UpperBb, UpperXx, VoteBbb, VoteFff, XxName};
use bridge::Bridge2State;
use bridge::state_rmp::StateR;
use exchange::global_actions::{BridgeSwitches, GlobalActionError, membership, schedule_freeze, subtract_held};
use exchange::global_vote::{GlobalVotes, Support, VoteError};
use exchange::hard_policy::{HardPolicy, hard_policy};
use global_constants::ChainName;
use node115_staking::SnapshotStore;

use crate::l1_to_evm::L1ToEvm;
use crate::l1_validators::L1Validators;
use crate::ledgers::{put, take};

/// The choices that blocks take.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Choice {
    /// `G`: the last height.
    Freeze(u64),
    /// `ccc`: how many seconds a finished deposit waits for its statistics.
    DepositWait(String),
    /// `fff`: what `withdraw3` leaves in the bridge.
    Reserve(StateR),
    /// `BB(L)`: `withdraw3` stops.
    StopWithdrawals(bool),
    /// `BB(o)`: `withdraw3` goes on while it is stopped.
    IgnoreStop(bool),
    /// BB(l) sets the token zero contract or unsets its initial balance.
    SetUsdcContract(Address),
    SetEvmEnabled(bool),
    SetL1TransfersEnabled(bool),
    /// BB(b) clears the record surplus of token zero.
    ResetUsdcSurplus,
    /// BB(i) reduces held transfers in receiver order.
    SubtractHeld(Vec<(Address, u64)>),
    /// EE discards the oldest failure on true and retries it without data on false.
    ResolveTransfer(bool),
    /// `Z`: a validator is disabled or enabled again.
    DisableValidator(Address, bool),
    /// `aa`: the same for the IP of a node.
    DisableNodeIp(Ipv4Addr, bool),
    /// Asset IDs of the wire. A set also in #115.
    MarketsAtCap(BTreeSet<u32>),
    /// `XX`: the share of the signers that votes in the tracker `n` need.
    HardPolicy { n: XxName, q: String, i: String },
}

/// Selected proposals that need the rest of the block state.
#[derive(Debug, PartialEq)]
pub(crate) enum Selected {
    HardPolicy(HardPolicy),
    SetUsdcContract(Address),
    SetL1TransfersEnabled(bool),
}

impl Choice {
    /// `None` for the other choices.
    pub fn decode(action: &[u8]) -> Option<Self> {
        Some(match GlobalVote::decode(action)? {
            GlobalVote::G(height) => Self::Freeze(height),
            GlobalVote::BB(UpperBb::LowerL(BbAddress { a })) => Self::SetUsdcContract(a),
            GlobalVote::BB(UpperBb::B) => Self::ResetUsdcSurplus,
            GlobalVote::BB(UpperBb::I(mut rows)) => {
                rows.sort_unstable_by_key(|row| row.0);
                if rows.windows(2).any(|pair| pair[0].0 == pair[1].0) {
                    return None;
                }
                Self::SubtractHeld(rows)
            }
            GlobalVote::ee(enabled) => Self::SetEvmEnabled(enabled),
            GlobalVote::ii(enabled) => Self::SetL1TransfersEnabled(enabled),
            GlobalVote::EE(discard) => Self::ResolveTransfer(discard),
            GlobalVote::l(assets) => Self::MarketsAtCap(assets.into_iter().collect()),
            GlobalVote::ccc(vote) => Self::DepositWait(vote.t.to_owned()),
            GlobalVote::fff(VoteFff::B) => Self::Reserve(StateR::B),
            GlobalVote::fff(VoteFff::C(FffC { i, a })) => Self::Reserve(StateR::C { i, a }),
            GlobalVote::BB(UpperBb::UpperL(stop)) => Self::StopWithdrawals(stop),
            GlobalVote::BB(UpperBb::O(ignore)) => Self::IgnoreStop(ignore),
            GlobalVote::Z((validator, disabled)) => Self::DisableValidator(validator, disabled),
            GlobalVote::aa((ip, disabled)) => Self::DisableNodeIp(ip, disabled),
            // hl-node does not have the trackers of hash signatures, `l` and `a`.
            GlobalVote::XX(UpperXx { n: n @ (XxName::D | XxName::V), q, i }) => {
                Self::HardPolicy { n, q: q.to_owned(), i: i.to_owned() }
            }
            _ => return None,
        })
    }

    fn as_vote(&self) -> GlobalVote<'_> {
        match self {
            Self::Freeze(height) => GlobalVote::G(*height),
            Self::SetUsdcContract(a) => GlobalVote::BB(UpperBb::LowerL(BbAddress { a: *a })),
            Self::ResetUsdcSurplus => GlobalVote::BB(UpperBb::B),
            Self::SubtractHeld(rows) => GlobalVote::BB(UpperBb::I(rows.clone())),
            Self::SetEvmEnabled(enabled) => GlobalVote::ee(*enabled),
            Self::SetL1TransfersEnabled(enabled) => GlobalVote::ii(*enabled),
            Self::ResolveTransfer(discard) => GlobalVote::EE(*discard),
            Self::MarketsAtCap(assets) => GlobalVote::l(assets.iter().copied().collect()),
            Self::DepositWait(t) => GlobalVote::ccc(VoteBbb { t }),
            Self::Reserve(StateR::B) => GlobalVote::fff(VoteFff::B),
            Self::Reserve(StateR::C { i, a }) => GlobalVote::fff(VoteFff::C(FffC { i: *i, a: *a })),
            Self::StopWithdrawals(stop) => GlobalVote::BB(UpperBb::UpperL(*stop)),
            Self::IgnoreStop(ignore) => GlobalVote::BB(UpperBb::O(*ignore)),
            Self::DisableValidator(validator, disabled) => GlobalVote::Z((*validator, *disabled)),
            Self::DisableNodeIp(ip, disabled) => GlobalVote::aa((*ip, *disabled)),
            Self::HardPolicy { n, q, i } => GlobalVote::XX(UpperXx { n: *n, q, i }),
        }
    }
}

/// The words `i` and `a` of the member `r` of Bridge2.
pub(crate) fn pair(r: &StateR) -> Option<(u64, u64)> {
    match *r {
        StateR::B => None,
        StateR::C { i, a } => Some((i, a)),
    }
}

/// `disabled_validators` and `disabled_node_ips` of `c_staking` (`+0x310`,
/// `+0x328`). A node that finds itself here ends: `crate::home_node`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DisabledNodes {
    /// Validators, not their signers.
    pub validators: BTreeSet<Address>,
    pub ips: BTreeSet<Ipv4Addr>,
}

impl DisabledNodes {
    /// All zero bytes for the default.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, self.validators.iter().copied().collect::<Vec<_>>());
        put(&mut out, self.ips.iter().map(Ipv4Addr::octets).collect::<Vec<_>>());
        out
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, String> {
        Ok(Self {
            validators: take::<Vec<Address>>(input)?.into_iter().collect(),
            ips: take::<Vec<[u8; 4]>>(input)?.into_iter().map(Ipv4Addr::from).collect(),
        })
    }
}

#[derive(Debug, Default, PartialEq)]
pub(crate) struct Freeze {
    votes: GlobalVotes,
    /// `scheduled_freeze_height`, Exchange `+0x10e8`.
    pub height: Option<u64>,
    /// Exchange +0x37da when no L1ToEvm is present. Older ledger files
    /// could have a bridge stop here even with transfer state installed.
    pub withdrawals_stopped: bool,
}

type Row = (Vec<u8>, (Vec<[u8; 32]>, Vec<Address>));

impl Freeze {
    /// BB(L), withdraw3 and EVM settlement use the same HyperEvm.ul.
    /// Preserve a stop from either section of an older ledger. Once
    /// transfer state exists it owns the switch until detached.
    pub fn attach_transfers(&mut self, state: &mut L1ToEvm) {
        state.usdc_stopped |= std::mem::take(&mut self.withdrawals_stopped);
    }

    pub fn stopped(&self, transfers: Option<&L1ToEvm>) -> bool {
        self.withdrawals_stopped || transfers.is_some_and(|state| state.usdc_stopped)
    }

    /// All zero bytes for the default.
    pub fn encode(&self) -> Vec<u8> {
        let row = |(proposal, support): (&[u8], &Support)| -> Row {
            let validators = support.validators.iter().copied().collect();
            (proposal.to_vec(), (validators, support.listed.iter().copied().collect()))
        };
        let mut out = Vec::new();
        put(&mut out, self.votes.proposals().map(row).collect::<Vec<_>>());
        put(&mut out, self.height);
        out
    }

    pub fn decode(input: &mut &[u8]) -> Result<Self, String> {
        let row = |(proposal, (validators, listed)): Row| {
            let validators = validators.into_iter().collect();
            (proposal, Support { validators, listed: listed.into_iter().collect() })
        };
        let votes = GlobalVotes::from_proposals(take::<Vec<Row>>(input)?.into_iter().map(row));
        Ok(Self { votes, height: take(input)?, withdrawals_stopped: false })
    }

    #[cfg(test)]
    pub fn sample() -> Self {
        let support = Support { validators: [[88; 32], [89; 32]].into(), listed: [[90; 20]].into() };
        let proposal = GlobalVote::G(91).encode(ContainerMode::Map).expect("a short vote");
        let votes = GlobalVotes::from_proposals([(proposal, support)]);
        Self { votes, height: Some(92), withdrawals_stopped: true }
    }

    /// `Err` is a #115 tag. The caller applies a returned selection to the
    /// rest of the block state. Other decisions are applied here.
    /// `height` is that of the block with the vote. `set_at_cap` stores the
    /// markets of `l`.
    #[allow(clippy::too_many_arguments)]
    pub fn vote(
        &mut self,
        disabled: &mut DisabledNodes,
        validators: &L1Validators,
        bridge: &mut Bridge2State,
        transfers: &mut Option<L1ToEvm>,
        chain: ChainName,
        height: u64,
        signer: Address,
        choice: &Choice,
        set_at_cap: impl FnOnce(&BTreeSet<u32>) -> Result<(), u16>,
    ) -> Result<Option<Selected>, u16> {
        let epoch = validators.epoch();
        let mut snapshots = SnapshotStore::new(epoch.as_ref().map_or(0, |epoch| epoch.epoch));
        epoch.into_iter().for_each(|epoch| snapshots.insert_snapshot(epoch));
        let vote = choice.as_vote();
        let decided = self.votes.select(chain as u8, &snapshots, signer, &vote);
        let tag = |error: VoteError| error.status().expect("a decoded vote encodes");
        if !decided.map_err(tag)? {
            return Ok(None);
        }
        let applied = match *choice {
            Choice::MarketsAtCap(ref assets) => return set_at_cap(assets).map(|()| None),
            Choice::HardPolicy { n, ref q, ref i } => {
                return hard_policy(&UpperXx { n, q, i }).map(Selected::HardPolicy).map(Some).map_err(|error| error.status());
            }
            Choice::SetUsdcContract(a) => return Ok(Some(Selected::SetUsdcContract(a))),
            Choice::SetL1TransfersEnabled(enabled) => return Ok(Some(Selected::SetL1TransfersEnabled(enabled))),
            // 0x28ce436 writes Exchange +0x42ad. Store even a
            // first vote for false so the disabled state survives reload.
            Choice::SetEvmEnabled(enabled) => {
                let state = transfers.get_or_insert_with(L1ToEvm::default);
                self.attach_transfers(state);
                state.enabled = enabled;
                Ok(())
            }
            Choice::ResetUsdcSurplus => {
                if let Some(state) = transfers {
                    state.highest_rest = evm::u256::U256::ZERO;
                }
                Ok(())
            }
            Choice::SubtractHeld(ref rows) => {
                // A missing receiver is inserted even when the result is zero.
                // Keep absent state absent on refusal or an empty vote.
                let mut empty = Default::default();
                let balances = transfers.as_mut().map_or(&mut empty, |s| &mut s.put);
                let result = subtract_held(balances, rows);
                if !empty.is_empty() {
                    let state = transfers.insert(L1ToEvm { put: empty, ..Default::default() });
                    self.attach_transfers(state);
                }
                result.map(|_| ())
            }
            Choice::ResolveTransfer(discard) => {
                if let Some(state) = transfers {
                    state.resolve_failed_transfer(discard);
                }
                Ok(())
            }
            Choice::Freeze(freeze) => schedule_freeze(&mut self.height, height, freeze),
            Choice::DisableValidator(validator, on) => Ok(membership(&mut disabled.validators, validator, on)),
            Choice::DisableNodeIp(ip, on) => Ok(membership(&mut disabled.ips, ip, on)),
            _ => {
                let latched = match transfers {
                    Some(state) => &mut state.usdc_stopped,
                    None => &mut self.withdrawals_stopped,
                };
                let mut reserve = pair(&bridge.r);
                let (oaw, dvpd) = (&mut bridge.oaw, &mut bridge.dvpd);
                let switches = BridgeSwitches { latched, oaw, dvpd, reserve: &mut reserve };
                let applied = switches.apply(&vote).expect("the other choices are for the bridge");
                bridge.r = reserve.map_or(StateR::B, |(i, a)| StateR::C { i, a });
                applied
            }
        };
        applied.map(|()| None).map_err(|error: GlobalActionError| error.status().expect("a refusal has a tag"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l1_validators::{Profile, ValidatorStore};
    use exchange::global_vote::listed_addresses;
    use node115_staking::snapshot_publication::{Member, Moment, Snapshot};
    use std::num::NonZeroU64;

    const CHAIN: ChainName = ChainName::Testnet;

    /// Signers 1, 2 and 3 with 40, 30 and 30 of 100.
    fn validators() -> L1Validators {
        let member = |(n, stake): (u8, u64)| {
            let other = Profile { cold: [n; 20], stakes: [([0xd0; 20], stake)].into() };
            ([n; 32], Member { signer: [n; 20], other })
        };
        let moment = Moment { packed_date: 0, seconds: 0, nanos: 0 };
        let members: std::collections::BTreeMap<_, _> = [(1, 40), (2, 30), (3, 30)].map(member).into();
        let store = ValidatorStore {
            history: [(0, Snapshot { members: members.clone(), moment })].into(),
            active: members,
            moment,
            period: NonZeroU64::new(1).unwrap(),
            selected_epoch: 0,
            next_epoch: 1,
        };
        L1Validators { store: Some(store), ..Default::default() }
    }

    fn vote(state: &mut (Freeze, DisabledNodes), signer: Address, choice: Choice) -> Result<(), u16> {
        let action = choice.as_vote().encode(ContainerMode::Map).unwrap();
        assert_eq!(Choice::decode(&action).as_ref(), Some(&choice));
        let mut bridge = Bridge2State::new(CHAIN, [0; 20]);
        let policy =
            state.0.vote(&mut state.1, &validators(), &mut bridge, &mut None, CHAIN, 5, signer, &choice, |_| panic!("no vote on markets"));
        policy.map(|policy| assert_eq!(policy, None))
    }

    #[test]
    fn a_node_is_disabled_by_the_stake_and_one_listed_address() {
        let mut state = Default::default();
        let listed = listed_addresses(CHAIN as u8)[0];
        let (validator, ip) = ([9; 20], Ipv4Addr::new(192, 0, 2, 7));
        let sets = |validators: &[Address], ips: &[Ipv4Addr]| DisabledNodes {
            validators: validators.iter().copied().collect(),
            ips: ips.iter().copied().collect(),
        };
        let by_ip = |on| Choice::DisableNodeIp(ip, on);
        assert_eq!(vote(&mut state, [4; 20], by_ip(true)), Err(0x95));
        // All of the stake is not enough, and the address alone is not either.
        for signer in [[1; 20], [2; 20], [3; 20]] {
            assert_eq!(vote(&mut state, signer, by_ip(true)), Ok(()));
        }
        assert_eq!(state.1, sets(&[], &[]));
        assert_eq!(vote(&mut state, listed, by_ip(true)), Ok(()));
        assert_eq!(state.1, sets(&[], &[ip]));

        // The address first, then 40 and 70 of 100.
        let by_key = Choice::DisableValidator(validator, true);
        for (signer, expected) in [(listed, sets(&[], &[ip])), ([1; 20], sets(&[], &[ip])), ([2; 20], sets(&[validator], &[ip]))] {
            assert_eq!(vote(&mut state, signer, by_key.clone()), Ok(()));
            assert_eq!(state.1, expected);
        }
        // The other direction. A member that is not there is not refused.
        for on in [false, false] {
            for signer in [listed, [1; 20], [3; 20]] {
                assert_eq!(vote(&mut state, signer, by_ip(on)), Ok(()));
            }
            assert_eq!(state.1, sets(&[validator], &[]));
        }
        assert_eq!(state.0.height, None);
        // `G` needs no listed address.
        for signer in [[1; 20], [2; 20]] {
            assert_eq!(vote(&mut state, signer, Choice::Freeze(6)), Ok(()));
        }
        assert_eq!((state.0.height, state.1), (Some(6), sets(&[validator], &[])));
    }
}
