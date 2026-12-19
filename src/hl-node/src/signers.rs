//! `CSignerAction`: the signer of a validator leaves or enters the jail, or
//! votes to put another one there.
//!
//! The rules are those of `node115_staking`. The key that signs is the signer
//! of the validator, and needs no account.

use action_wire::Address;
use action_wire::user::nested::{CSigner, NestedAction};
use chrono::{Datelike, NaiveDateTime, Timelike};
use l1_shared::chain_ext::{ChainKind, chain_addresses, chain_wrapper_addresses};
use node115_staking::StakingChain;
use node115_staking::delegation::DelegationState;
use node115_staking::jailing::{JailingAction, JailingTime};
use node115_staking::snapshot::membership::StakingView;
use node115_staking::validator_lifecycle::ValidatorLifecycleState;

use crate::epochs::EpochTracker;

pub(crate) fn decode(action: &[u8]) -> Option<JailingAction> {
    let NestedAction::CSigner(action) = NestedAction::decode(action)? else { return None };
    Some(match action {
        CSigner::UnjailSelf => JailingAction::ManualUnjail,
        CSigner::JailSelf => JailingAction::SelfJail,
        CSigner::VoteJail { signer, jail_until } => {
            JailingAction::VoteToJail { target: signer, jail_until: time(jail_until)? }
        }
    })
}

/// #115 signs the text that it writes, so another one for the same time has
/// another signer there.
fn time(text: &str) -> Option<JailingTime> {
    let time: NaiveDateTime = text.parse().ok()?;
    let same = format!("{time:?}") == text;
    same.then(|| JailingTime::new(time.num_days_from_ce(), time.num_seconds_from_midnight(), time.nanosecond()))
}

/// `0x2c172e0`, after its admission checks. The outer error refuses the block,
/// and the inner one is a #115 tag.
pub(crate) fn run(
    state: &mut ValidatorLifecycleState,
    stakes: &DelegationState,
    epochs: &EpochTracker,
    chain: StakingChain,
    now: JailingTime,
    signer: Address,
    action: JailingAction,
) -> Result<Result<(), u16>, String> {
    let view = StakingView {
        history: &epochs.history,
        clock: epochs.current_round,
        delegations: stakes,
        live_limit: epochs.limit,
    };
    let kind = ChainKind::from_byte(chain as u8).ok_or("unknown chain")?;
    // `0x3c3c260` asks `0x46f3fc0` for the unjail and vote exemptions, and `0x3c35a10` and the
    // weights ask `0x46f40b0`; on Mainnet the second list has one more owner
    // (RE-008-i3928-protected-set-selectors-emulation).
    let lists = chain_addresses(kind).and_then(|own| Ok((own, chain_wrapper_addresses(kind)?)));
    match lists {
        Ok((own, wrapper)) => {
            state.private_ip_exempt = own.iter().copied().collect();
            state.protected_validators = wrapper.iter().copied().collect();
        }
        // `Local` has no list, and only a signer gets as far as that.
        Err(error) if view.contains_signer(state, &signer) => return Err(error.into()),
        Err(_) => {}
    }
    let result = view.apply_signer_action(state, signer, now, action);
    state.private_ip_exempt.clear();
    state.protected_validators.clear();
    Ok(result.map_err(|error| error.status_code()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use action_wire::user::ContainerMode;
    use l1_shared::chain_ext::{MAINNET_ADDRESSES, MAINNET_WRAPPER_EXTRA, TESTNET_ADDRESSES};
    use node115_staking::delegation::{ActiveValidatorStake, ValidatorDelegationInfo};
    use node115_staking::validator_lifecycle::{RegisteredValidator, ValidatorProfileInput};

    fn at(seconds: u32) -> JailingTime {
        JailingTime::new(739_252, seconds, 0)
    }

    fn vote(target: u8, seconds: u32) -> JailingAction {
        JailingAction::VoteToJail { target: [target; 20], jail_until: at(seconds) }
    }

    /// Owner and signer of each validator with its stake, from the last row.
    struct State {
        validators: ValidatorLifecycleState,
        stakes: DelegationState,
        epochs: EpochTracker,
        chain: StakingChain,
    }

    impl State {
        fn new(rows: &[(Address, u8, u64)]) -> Self {
            let mut validators = ValidatorLifecycleState { permissionless: true, ..Default::default() };
            let mut stakes = DelegationState::default();
            for &(owner, signer, stake) in rows {
                let profile = ValidatorProfileInput {
                    node_ip: [8, 8, 8, signer],
                    name: "name".into(),
                    description: String::new(),
                    commission_bps: 500,
                    disable_delegations: false,
                    signer: [signer; 20],
                };
                let row = RegisteredValidator {
                    profile,
                    registered_at: at(0),
                    last_signer_or_ip_change: at(0),
                    total_delegated: stake,
                };
                validators.validators.insert(owner, row);
                let info = ValidatorDelegationInfo {
                    profile_disabled: false,
                    delegations_disabled: false,
                    registered_at: at(0),
                };
                stakes.validators.insert(owner, info);
                let active = ActiveValidatorStake { epoch_min_stake: stake, current_stake: stake };
                stakes.active_stakes.insert(owner, active);
            }
            let mut epochs = EpochTracker { period: 1, n_keep: 1, ..Default::default() };
            epochs.end_block(&mut validators, &stakes);
            Self { validators, stakes, epochs, chain: StakingChain::Testnet }
        }

        fn run(&mut self, seconds: u32, signer: u8, action: JailingAction) -> Result<Result<(), u16>, String> {
            let Self { validators, stakes, epochs, chain } = self;
            run(validators, stakes, epochs, *chain, at(seconds), [signer; 20], action)
        }
    }

    #[test]
    fn actions_decode_with_one_text_for_each_time() {
        let encode = |action: CSigner<'_>| NestedAction::CSigner(action).encode(ContainerMode::Map).unwrap();
        assert_eq!(decode(&encode(CSigner::UnjailSelf)), Some(JailingAction::ManualUnjail));
        assert_eq!(decode(&encode(CSigner::JailSelf)), Some(JailingAction::SelfJail));
        let vote = |jail_until: &str| decode(&encode(CSigner::VoteJail { signer: [7; 20], jail_until }));
        for (text, nanos) in [("", 0), (".120", 120_000_000), (".000120", 120_000), (".000000120", 120)] {
            let jail_until = JailingTime::new(739_252, 3_661, nanos);
            let expected = JailingAction::VoteToJail { target: [7; 20], jail_until };
            assert_eq!(vote(&format!("2025-01-01T01:01:01{text}")), Some(expected));
        }
        for text in ["2025-01-01T01:01:01.12", "2025-01-01T01:01:01.000", "2025-1-01T01:01:01", "2025-02-29T00:00:00", "2025-01-01T01:01:01Z", ""] {
            assert_eq!(vote(text), None, "{text}");
        }
        assert_eq!(decode(b"\x81\xa4type\xa4noop"), None);
    }

    #[test]
    fn a_signer_leaves_the_jail_once_in_five_minutes() {
        let mut state = State::new(&[([1; 20], 11, 100)]);
        assert_eq!(state.run(0, 11, JailingAction::SelfJail), Ok(Ok(())));
        assert!(state.validators.jailed_signers.contains(&[11; 20]));
        assert_eq!(state.run(1, 11, JailingAction::ManualUnjail), Ok(Ok(())));
        assert!(state.validators.jailed_signers.is_empty());
        assert_eq!(state.run(2, 11, JailingAction::SelfJail), Ok(Ok(())));
        assert_eq!(state.run(300, 11, JailingAction::ManualUnjail), Ok(Err(0x9f)));
        assert_eq!(state.run(301, 11, JailingAction::ManualUnjail), Ok(Ok(())));
        // The owner is not the signer.
        assert_eq!(state.run(301, 1, JailingAction::SelfJail), Ok(Err(0x99)));
    }

    /// Three validators of the chain, one with most of the stake, and 15.
    fn voters() -> State {
        let [a, b, c, _] = TESTNET_ADDRESSES;
        State::new(&[(a, 11, 10), (b, 12, 10), (c, 13, 10), ([4; 20], 14, 100), ([5; 20], 15, 10)])
    }

    #[test]
    fn three_validators_of_the_chain_send_a_signer_to_jail() {
        let mut state = voters();
        // The stake of the epoch counts, and not what is left of it.
        state.stakes.active_stakes.clear();
        for (signer, until) in [(14, 500), (11, 900), (12, 600)] {
            assert_eq!(state.run(0, signer, vote(15, until)), Ok(Ok(())));
            assert!(state.validators.jailed_signers.is_empty());
        }
        assert_eq!(state.run(0, 13, vote(15, 700)), Ok(Ok(())));
        assert_eq!(state.validators.jailed_signers, [[15; 20]].into());
        // Of the times in order, the one that half of the weight reaches.
        assert_eq!(state.validators.jailed_until, [([15; 20], at(700))].into());
        assert!(state.validators.jail_votes.is_empty());
        assert_eq!(state.run(699, 15, JailingAction::ManualUnjail), Ok(Err(0xa0)));
        assert_eq!(state.run(700, 15, JailingAction::ManualUnjail), Ok(Ok(())));
    }

    #[test]
    fn validators_of_the_chain_cannot_be_voted_into_jail() {
        let mut state = voters();
        for signer in [11, 12, 13, 14, 15] {
            assert_eq!(state.run(0, signer, vote(11, 900)), Ok(Ok(())));
        }
        assert!(state.validators.jail_votes.is_empty() && state.validators.jailed_signers.is_empty());
        // What belongs to the chain does not stay.
        assert!(state.validators.protected_validators.is_empty());
        assert!(state.validators.private_ip_exempt.is_empty());
    }

    #[test]
    fn the_extra_mainnet_owner_can_be_voted_on_and_has_to_wait() {
        let [a, ..] = MAINNET_ADDRESSES;
        let mainnet = || {
            let mut state = State::new(&[(a, 11, 10), (MAINNET_WRAPPER_EXTRA, 12, 10), ([4; 20], 14, 100)]);
            state.chain = StakingChain::Mainnet;
            state
        };
        let mut state = mainnet();
        assert_eq!(state.run(0, 14, vote(11, 900)), Ok(Ok(())));
        assert!(state.validators.jail_votes.is_empty() && state.validators.jailed_signers.is_empty());
        // Only the list of `0x46f40b0` has this owner, and the vote asks the other one.
        assert_eq!(state.run(0, 14, vote(12, 900)), Ok(Ok(())));
        let counted = state.validators.jail_votes.contains_key(&[12; 20]);
        assert!(counted || state.validators.jailed_signers.contains(&[12; 20]));
        // Both leave the jail by themselves, but only `a` skips the five minutes.
        for (signer, second) in [(11, Ok(())), (12, Err(0x9f))] {
            let mut state = mainnet();
            assert_eq!(state.run(0, signer, JailingAction::SelfJail), Ok(Ok(())));
            assert_eq!(state.run(1, signer, JailingAction::ManualUnjail), Ok(Ok(())));
            assert_eq!(state.run(2, signer, JailingAction::SelfJail), Ok(Ok(())));
            assert_eq!(state.run(3, signer, JailingAction::ManualUnjail), Ok(second));
        }
    }

    #[test]
    fn the_row_of_the_epoch_says_who_is_a_signer() {
        let mut state = State::new(&[([1; 20], 11, 100), ([2; 20], 12, 50)]);
        let noop = JailingAction::ManualUnjail;
        // A newer row without stakes is not the epoch yet.
        state.epochs.begin_block(1);
        state.epochs.n_keep = 2;
        state.epochs.end_block(&mut state.validators, &DelegationState::default());
        assert_eq!(state.run(0, 12, noop), Ok(Ok(())));
        state.epochs.begin_block(2000);
        assert_eq!(state.run(0, 12, noop), Ok(Err(0x99)));
        // Without a row, the stakes of now count, up to the limit.
        state.epochs = EpochTracker { period: 1, limit: Some(1), ..Default::default() };
        assert_eq!(state.run(0, 11, noop), Ok(Ok(())));
        assert_eq!(state.run(0, 12, noop), Ok(Err(0x99)));
    }

    #[test]
    fn a_local_chain_has_no_list() {
        let mut state = State::new(&[([1; 20], 11, 100)]);
        state.chain = StakingChain::Local;
        assert_eq!(state.run(0, 11, JailingAction::SelfJail), Err("invalid chain".into()));
        assert_eq!(state.run(0, 1, JailingAction::SelfJail), Ok(Err(0x99)));
    }
}
