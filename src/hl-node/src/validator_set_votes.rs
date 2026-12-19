//! What validators send about the validator set of a coming epoch: their
//! signatures of it for the bridge contract (`SignValidatorSetUpdateAction`,
//! action arm 30, `0x44d69f0`), and that Ethereum finalized it
//! (`VoteEthFinalizedValidatorSetUpdateAction`, arm 46, `0x44d7f10`).
//!
//! Both read the set of the selected epoch at `+0x58` of the validator
//! history for the voter, and compare the proposed set with the rows
//! `0x36c7b30` gives for its epoch (`0x9b` without them, `0x37` if they
//! differ). The vote that completes a quorum for a finalized set selects its
//! epoch: `0x44d80da` stores it at `+0x58`. The evidence is in
//! `research/work-items/RE-011-node115-bridge-validator-set-votes` and
//! `RE-011-i3917-bridge-validator-set-dispatch`.

use std::collections::BTreeSet;

use action_wire::Address;
use action_wire::user::nested::{NestedAction, ValidatorSet};
use bridge::{Bridge2State, BridgeMachineError, BridgeVoteOutcome, ValidatorSetUpdate};

use crate::l1_validators::L1Validators;
use crate::withdrawal_votes::recover;

#[derive(Debug)]
pub(crate) enum Request {
    Sign { set: ValidatorSetUpdate, signature: [u8; 65] },
    Finalized(ValidatorSetUpdate),
}

/// The profiles go into a set of (stake, first, second) rows, as in the
/// `BTreeSet` of 48-byte rows that both handlers read from the action: the
/// order is that of the set, and a repeated profile counts once.
fn update(ValidatorSet { profiles, epoch }: ValidatorSet) -> ValidatorSetUpdate {
    let members: BTreeSet<_> = profiles.into_iter().map(|p| (p.value, p.first, p.second)).collect();
    ValidatorSetUpdate { epoch, members }
}

impl Request {
    pub fn decode(action: &[u8]) -> Option<Self> {
        match NestedAction::decode(action)? {
            NestedAction::SignValidatorSetUpdate { validator_set, signature } => {
                Some(Self::Sign { set: update(validator_set), signature: signature.0 })
            }
            NestedAction::VoteEthFinalizedValidatorSetUpdate(set) => Some(Self::Finalized(update(set))),
            _ => None,
        }
    }

    fn set(&self) -> &ValidatorSetUpdate {
        match self {
            Self::Sign { set, .. } | Self::Finalized(set) => set,
        }
    }
}

/// `Ok(Err(tag))` is a refusal with a #115 tag; the success does not say
/// whether the vote decided. `Err` is where #115 panics.
pub(crate) fn run(
    validators: &mut L1Validators,
    bridge: &mut Bridge2State,
    signer: Address,
    request: &Request,
) -> Result<Result<(), u16>, String> {
    // The voter is looked up first (`0x2b`, or `0x9b` without the selected
    // epoch), before anything else.
    let set = match validators.electorate() {
        Ok(set) => set,
        Err(tag) => return Ok(Err(tag)),
    };
    let proposed = request.set();
    // `0x36c7b30` runs after the range check and the recovery. Where it would
    // panic, the machine is given no recorded rows: it reaches that point
    // exactly when it refuses them with `0x9b`, and changes nothing before.
    let (recorded, panic) = match validators.recorded(proposed.epoch) {
        Ok(recorded) => (recorded, None),
        Err(panic) => (None, Some(panic)),
    };
    let result = match request {
        Request::Sign { set: proposed, signature } => {
            bridge.sign_validator_set_update(signer, proposed, *signature, &set, recorded.as_ref(), recover)
        }
        Request::Finalized(proposed) => bridge.vote_validator_set_finalized(signer, proposed, &set, recorded.as_ref()),
    };
    match (result, panic) {
        (Err(BridgeMachineError::MissingEpoch(_)), Some(panic)) => Err(panic),
        (Ok(BridgeVoteOutcome::QuorumReached { .. }), _) if matches!(request, Request::Finalized(_)) => {
            let store = validators.store.as_mut().expect("an electorate has a store");
            store.selected_epoch = proposed.epoch;
            Ok(Ok(()))
        }
        (Ok(_), _) => Ok(Ok(())),
        (Err(error), _) => Ok(Err(error.discriminant().expect("every refusal here has a tag"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l1_validators::{Profile, ValidatorStore};
    use crate::withdrawal_votes::recovery_vectors::{bridge, proposed, row, rows, signer};
    use action_wire::user::ContainerMode;
    use action_wire::user::nested::{Signature, ValidatorProfile};
    use global_constants::ChainName;
    use node115_staking::snapshot_publication::{Member, Members, Moment, Snapshot};
    use std::num::NonZeroU64;

    const SELECTED: u64 = 63;

    /// Members of an epoch from (stakes, signer, cold) rows; keys follow the order.
    fn members(rows: &[(&[u64], [u8; 20], [u8; 20])]) -> Members<Profile> {
        let member = |(i, &(stakes, signer, cold)): (usize, &(&[u64], _, _))| {
            let stakes = stakes.iter().enumerate().map(|(j, &s)| ([j as u8 + 0x70; 20], s)).collect();
            ([i as u8 + 1; 32], Member { signer, other: Profile { cold, stakes } })
        };
        rows.iter().enumerate().map(member).collect()
    }

    /// The rows of [`proposed`], with the stake of the third split in two.
    fn recorded() -> Members<Profile> {
        members(&[(&[100], [0xa1; 20], [0xc1; 20]), (&[200], [0xa2; 20], [0xc2; 20]), (&[299, 1], [0xa3; 20], [0xc3; 20])])
    }

    /// Epoch 63, selected, holds the three signers with equal stakes; 64 holds `next`.
    fn validators(hots: [[u8; 20]; 3], next: Option<Members<Profile>>) -> L1Validators {
        let moment = Moment { packed_date: 0, seconds: 0, nanos: 0 };
        let current = members(&hots.map(|hot| (&[100][..], hot, [0xee; 20])));
        let mut history: std::collections::BTreeMap<_, _> = [(SELECTED, Snapshot { members: current, moment })].into();
        if let Some(members) = next {
            history.insert(64, Snapshot { members, moment });
        }
        let store = ValidatorStore {
            history,
            active: Default::default(),
            moment,
            period: NonZeroU64::new(1).unwrap(),
            selected_epoch: SELECTED,
            next_epoch: 65,
        };
        L1Validators { store: Some(store), ..Default::default() }
    }

    fn action(set: &ValidatorSetUpdate) -> ValidatorSet {
        // Out of order, and one profile twice: the handlers read a set.
        let mut profiles: Vec<_> =
            set.members.iter().map(|&(value, first, second)| ValidatorProfile { value, first, second }).collect();
        profiles.reverse();
        profiles.push(profiles[0]);
        ValidatorSet { profiles, epoch: set.epoch }
    }

    fn decode(action: NestedAction) -> Request {
        Request::decode(&action.encode(ContainerMode::Map).unwrap()).unwrap()
    }

    /// `0x36c7b30` reads the cold address at `+0x34` and sums the stakes with
    /// saturation; the rows equal those that the signatures cover.
    #[test]
    fn the_recorded_set_has_the_cold_addresses() {
        let v = validators([[1; 20], [2; 20], [3; 20]], Some(recorded()));
        assert_eq!(v.recorded(64), Ok(Some(proposed())));
        assert_eq!(v.recorded(65), Ok(None));
        let set = v.electorate().unwrap();
        assert_eq!(set.validators.iter().map(|s| s.cold_address).collect::<Vec<_>>(), [[0xee; 20]; 3]);
        let huge = members(&[(&[u64::MAX, 5], [1; 20], [2; 20])]);
        assert_eq!(huge.values().next().unwrap().other.power(), u64::MAX);
        let twice = members(&[(&[100], [0xa1; 20], [0xc1; 20]), (&[60, 40], [0xa1; 20], [0xc1; 20])]);
        let v = validators([[1; 20], [2; 20], [3; 20]], Some(twice));
        assert_eq!(v.recorded(64), Err("assertion failed: profiles.insert(validator_profile)".into()));
    }

    #[test]
    fn actions_decode_to_the_set_they_name() {
        let set = proposed();
        let signature = Signature([7; 65]);
        let request = decode(NestedAction::SignValidatorSetUpdate { validator_set: action(&set), signature });
        assert!(matches!(request, Request::Sign { set: ref s, signature } if *s == set && signature == [7; 65]));
        let request = decode(NestedAction::VoteEthFinalizedValidatorSetUpdate(action(&set)));
        assert!(matches!(request, Request::Finalized(ref s) if *s == set));
        let other = NestedAction::ValidatorSignWithdrawal { user: [1; 20], destination: [2; 20], usd: 3, nonce: 4, signature };
        assert!(Request::decode(&other.encode(ContainerMode::Map).unwrap()).is_none());
    }

    /// Arm 30 with real secp256k1 recovery, then arm 46 until the quorum
    /// selects epoch 64.
    #[test]
    fn signed_and_finalized_sets_through_the_handlers() {
        let rows = rows();
        let set = proposed();
        for chain in [ChainName::Testnet, ChainName::Mainnet] {
            let hots = ["v27", "v28", "r2"].map(|case| signer(&rows, case, "valset", chain));
            let sig = |case: &str| row(&rows, case, "valset", chain, "correct").signature;
            let sign = |signature| Request::Sign { set: set.clone(), signature };
            let mut state = bridge(chain);
            macro_rules! send {
                ($v:expr, $by:expr, $request:expr) => {
                    run($v, &mut state, $by, $request)
                };
            }

            // The voter first: no selected snapshot, then not a member.
            let mut v = validators(hots, Some(recorded()));
            v.store.as_mut().unwrap().selected_epoch = 62;
            assert_eq!(send!(&mut v, hots[0], &sign(sig("v27"))), Ok(Err(0x9b)));
            let mut v = validators(hots, Some(recorded()));
            assert_eq!(send!(&mut v, [0xa1; 20], &sign(sig("v27"))), Ok(Err(0x2b)));
            // The range, then the signature, then the recorded rows.
            let mut large = set.clone();
            large.members.insert((0x0ccc_cccc_cccc_cccc, [9; 20], [9; 20]));
            let request = Request::Sign { set: large, signature: sig("v27") };
            assert_eq!(send!(&mut v, hots[0], &request), Ok(Err(0x154)));
            assert_eq!(send!(&mut v, hots[0], &sign(sig("r0"))), Ok(Err(0x7e)));
            assert_eq!(send!(&mut v, hots[0], &sign(sig("v28"))), Ok(Err(0x12e)));
            assert_eq!(send!(&mut validators(hots, None), hots[0], &sign(sig("v27"))), Ok(Err(0x9b)));
            // The cold address of a row is part of the comparison.
            let mut other = recorded();
            other.values_mut().next().unwrap().other.cold = [0xa1; 20];
            assert_eq!(send!(&mut validators(hots, Some(other)), hots[0], &sign(sig("v27"))), Ok(Err(0x37)));
            // Repeated rows panic, but only once the signature passed.
            let twice = members(&[(&[100], [0xa1; 20], [0xc1; 20]), (&[100], [0xa1; 20], [0xc1; 20])]);
            let mut bad = validators(hots, Some(twice));
            assert_eq!(send!(&mut bad, hots[0], &sign(sig("r0"))), Ok(Err(0x7e)));
            assert!(send!(&mut bad, hots[0], &sign(sig("v27"))).is_err());
            assert!(send!(&mut bad, hots[0], &Request::Finalized(set.clone())).is_err());
            assert!(state.validator_set_signatures.is_empty() && state.validator_set_finalized_votes.is_empty());

            for (hot, case) in hots.iter().zip(["v27", "v28", "r2"]) {
                assert_eq!(send!(&mut v, *hot, &sign(sig(case))), Ok(Ok(())));
            }
            assert!(state.validator_set_signatures[&64].decided);
            assert_eq!(state.validator_set_signatures[&64].signatures.len(), 3);

            // An epoch at or below the selected one changes nothing.
            let old = ValidatorSetUpdate { epoch: SELECTED - 1, ..set.clone() };
            let mut at = validators(hots, Some(recorded()));
            let moment = Moment { packed_date: 0, seconds: 0, nanos: 0 };
            at.store.as_mut().unwrap().history.insert(SELECTED - 1, Snapshot { members: recorded(), moment });
            let before = state.clone();
            assert_eq!(send!(&mut at, hots[0], &Request::Finalized(old)), Ok(Ok(())));
            assert_eq!(state, before);

            let finalized = Request::Finalized(set.clone());
            for hot in &hots[..2] {
                assert_eq!(send!(&mut v, *hot, &finalized), Ok(Ok(())));
                assert_eq!(v.store.as_ref().unwrap().selected_epoch, SELECTED);
            }
            assert_eq!(send!(&mut v, hots[2], &finalized), Ok(Ok(())));
            // `0x44d80da`: the quorum selects the epoch, whose validators vote next.
            assert_eq!(v.store.as_ref().unwrap().selected_epoch, 64);
            assert!(state.validator_set_finalized_votes[&64].decided);
            assert_eq!(send!(&mut v, hots[0], &finalized), Ok(Err(0x2b)));
            assert_eq!(send!(&mut v, [0xa1; 20], &finalized), Ok(Ok(())));
            assert_eq!(v.electorate().unwrap().validators[2].power, 300);
        }
    }
}
