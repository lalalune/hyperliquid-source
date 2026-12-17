//! `CValidatorAction`: a validator registers, or changes its profile.
//!
//! The rules are those of `node115_staking::validator_lifecycle`. Who may
//! register, and how often a signer or an address may change, are part of the
//! state. Nothing here sets them.

use action_wire::Address;
use action_wire::user::nested::{CValidator, NestedAction};
use l1_shared::chain_ext::{ChainKind, chain_addresses, chain_wrapper_addresses};
use node115_staking::delegation::{DelegationState, StakingChain};
use node115_staking::jailing::JailingTime;
use node115_staking::validator_lifecycle::{
    RegisteredValidator, TAG_ACTION_DISABLED_ON_CHAIN, ValidatorLifecycleState, ValidatorProfileInput,
    ValidatorProfilePatch,
};
use node115_staking::withdrawal_queue::WithdrawalQueueState;

use crate::delegation::{Time, from_time, lend, to_time};
use crate::epochs::EpochTracker;
use crate::ledgers::{put, take};

type ProfileRow = ((u32, (String, String)), (u64, (bool, Address)));
type ValidatorRow = (Address, (ProfileRow, (Time, (Time, u64))));
type VoteRow = ((Address, Address), Time);

#[derive(Debug)]
pub(crate) enum Request {
    Register { profile: ValidatorProfileInput, initial_wei: u64, skip_jail: bool },
    Unregister,
    Change { patch: ValidatorProfilePatch, skip_jail: bool },
}

impl Request {
    pub fn decode(action: &[u8]) -> Option<Self> {
        let NestedAction::CValidator(action) = NestedAction::decode(action)? else { return None };
        Some(match action {
            CValidator::Register { profile, unjailed, initial_wei } => Self::Register {
                profile: ValidatorProfileInput {
                    node_ip: profile.node_ip.octets(),
                    name: profile.name.to_owned(),
                    description: profile.description.to_owned(),
                    commission_bps: profile.commission_bps,
                    disable_delegations: profile.delegations_disabled,
                    signer: profile.signer,
                },
                initial_wei,
                skip_jail: unjailed,
            },
            CValidator::Unregister => Self::Unregister,
            CValidator::ChangeProfile {
                node_ip,
                name,
                description,
                unjailed,
                disable_delegations,
                commission_bps,
                signer,
            } => Self::Change {
                patch: ValidatorProfilePatch {
                    node_ip: node_ip.map(|ip| ip.octets()),
                    name: name.map(str::to_owned),
                    description: description.map(str::to_owned),
                    commission_bps,
                    disable_delegations,
                    signer,
                },
                skip_jail: unjailed,
            },
        })
    }
}

/// What the action reads besides the validators.
pub(crate) struct Context<'a> {
    pub stakes: &'a mut DelegationState,
    pub queue: &'a mut WithdrawalQueueState,
    pub epochs: &'a EpochTracker,
    pub chain: StakingChain,
    pub now: JailingTime,
    pub native_token: bool,
}

/// `0x2c77640`. The outer error refuses the block, and the inner one is a #115
/// tag.
pub(crate) fn run(
    state: &mut ValidatorLifecycleState,
    context: Context<'_>,
    user: Address,
    request: Request,
) -> Result<Result<(), u16>, String> {
    let Context { stakes, queue, epochs, chain, now, native_token } = context;
    if matches!(request, Request::Unregister) {
        // `0x2c77671`, before anything else is read.
        return Ok(Err(TAG_ACTION_DISABLED_ON_CHAIN));
    }
    let kind = ChainKind::from_byte(chain as u8).ok_or("unknown chain")?;
    // A `Local` chain has no lists. Nobody can register there, so only a state
    // made elsewhere has a validator whose change needs them.
    let lists = chain_addresses(kind).and_then(|own| Ok((own, chain_wrapper_addresses(kind)?)));
    match lists {
        Ok((own, wrapper)) => {
            state.private_ip_exempt = own.iter().copied().collect();
            state.protected_validators = wrapper.iter().copied().collect();
        }
        Err(error) if state.validators.contains_key(&user) => return Err(error.into()),
        Err(_) => {}
    }
    let result = match request {
        Request::Register { profile, initial_wei, skip_jail } => {
            lend(stakes, queue, native_token, user, |stakes| {
                let history = Some((&epochs.history, epochs.current_round));
                state.register_live_at(stakes, chain, now, user, profile, initial_wei, skip_jail, history)
            })
        }
        Request::Change { patch, skip_jail } => {
            state
                .submit_profile_change_live(stakes, chain, now, user, patch, skip_jail, &epochs.history)
                .map_err(|error| error.native_tag())
        }
        Request::Unregister => unreachable!("answered above"),
    };
    state.private_ip_exempt.clear();
    state.protected_validators.clear();
    Ok(result)
}

fn rows<'a>(times: impl IntoIterator<Item = (&'a Address, &'a JailingTime)>) -> Vec<(Address, Time)> {
    times.into_iter().map(|(user, time)| (*user, from_time(time))).collect()
}

/// All zero bytes for the default.
pub(crate) fn encode(state: &ValidatorLifecycleState) -> Vec<u8> {
    let mut out = Vec::new();
    put(&mut out, state.permissionless);
    put(&mut out, state.allowlist.iter().copied().collect::<Vec<_>>());
    put(&mut out, (state.per_validator_change_cooldown_secs, state.per_validator_change_cooldown_nanos));
    put(&mut out, (state.global_change_cooldown_secs, state.global_change_cooldown_nanos));
    // The default is 1970-01-01.
    let mut last = state.last_global_signer_or_ip_change;
    last.major = last.major.wrapping_sub(JailingTime::EPOCH.major);
    put(&mut out, from_time(&last));
    let validators = state.validators.iter().map(|(validator, row)| {
        let p = &row.profile;
        let text = (u32::from_be_bytes(p.node_ip), (p.name.clone(), p.description.clone()));
        let times = (from_time(&row.registered_at), (from_time(&row.last_signer_or_ip_change), row.total_delegated));
        (*validator, ((text, (p.commission_bps, (p.disable_delegations, p.signer))), times))
    });
    put(&mut out, validators.collect::<Vec<ValidatorRow>>());
    put(&mut out, state.missing_time_rows.iter().copied().collect::<Vec<_>>());
    let votes = state.jail_votes.iter().flat_map(|(target, votes)| {
        votes.iter().map(|(voter, until)| ((*target, *voter), from_time(until)))
    });
    put(&mut out, votes.collect::<Vec<VoteRow>>());
    put(&mut out, state.jailed_signers.iter().copied().collect::<Vec<_>>());
    put(&mut out, rows(&state.jailed_until));
    put(&mut out, rows(&state.last_manual_unjail));
    put(&mut out, state.retired_signers.iter().copied().collect::<Vec<_>>());
    put(&mut out, state.retired_signer_owners.iter().map(|(s, o)| (*s, *o)).collect::<Vec<_>>());
    put(&mut out, state.retired_signer_rounds.iter().map(|(s, r)| (*s, *r)).collect::<Vec<_>>());
    out
}

pub(crate) fn decode(input: &mut &[u8]) -> Result<ValidatorLifecycleState, String> {
    let mut state = ValidatorLifecycleState { permissionless: take(input)?, ..Default::default() };
    state.allowlist = take::<Vec<Address>>(input)?.into_iter().collect();
    (state.per_validator_change_cooldown_secs, state.per_validator_change_cooldown_nanos) = take(input)?;
    (state.global_change_cooldown_secs, state.global_change_cooldown_nanos) = take(input)?;
    let mut last = to_time(take(input)?);
    last.major = last.major.wrapping_add(JailingTime::EPOCH.major);
    state.last_global_signer_or_ip_change = last;
    for (validator, ((text, rest), times)) in take::<Vec<ValidatorRow>>(input)? {
        let (node_ip, (name, description)) = text;
        let (commission_bps, (disable_delegations, signer)) = rest;
        let (registered_at, (last_change, total_delegated)) = times;
        let row = RegisteredValidator {
            profile: ValidatorProfileInput {
                node_ip: node_ip.to_be_bytes(),
                name,
                description,
                commission_bps,
                disable_delegations,
                signer,
            },
            registered_at: to_time(registered_at),
            last_signer_or_ip_change: to_time(last_change),
            total_delegated,
        };
        state.validators.insert(validator, row);
    }
    state.missing_time_rows = take::<Vec<Address>>(input)?.into_iter().collect();
    for ((target, voter), until) in take::<Vec<VoteRow>>(input)? {
        state.jail_votes.entry(target).or_default().insert(voter, to_time(until));
    }
    state.jailed_signers = take::<Vec<Address>>(input)?.into_iter().collect();
    let mut times = || -> Result<_, String> {
        Ok(take::<Vec<(Address, Time)>>(input)?.into_iter().map(|(user, time)| (user, to_time(time))).collect())
    };
    state.jailed_until = times()?;
    state.last_manual_unjail = times()?;
    state.retired_signers = take::<Vec<Address>>(input)?.into_iter().collect();
    state.retired_signer_owners = take::<Vec<(Address, Address)>>(input)?.into_iter().collect();
    state.retired_signer_rounds = take::<Vec<(Address, u64)>>(input)?.into_iter().collect();
    Ok(state)
}

#[cfg(test)]
pub(crate) fn sample() -> ValidatorLifecycleState {
    let time = |n: i32| JailingTime { major: n, seconds: 122, nanos: 123 };
    let validator = |n: u8, set| RegisteredValidator {
        profile: ValidatorProfileInput {
            node_ip: [n, 124, 125, 126],
            name: "name".into(),
            description: "text".into(),
            commission_bps: 127,
            disable_delegations: set,
            signer: [n + 1; 20],
        },
        registered_at: time(128),
        last_signer_or_ip_change: time(129),
        total_delegated: 130,
    };
    ValidatorLifecycleState {
        permissionless: true,
        allowlist: [[131; 20]].into(),
        per_validator_change_cooldown_secs: 132,
        per_validator_change_cooldown_nanos: 133,
        global_change_cooldown_secs: 134,
        global_change_cooldown_nanos: 135,
        last_global_signer_or_ip_change: time(136),
        validators: [([137; 20], validator(138, true)), ([140; 20], validator(141, false))].into(),
        missing_time_rows: [[137; 20]].into(),
        jail_votes: [([143; 20], [([144; 20], time(145))].into())].into(),
        jailed_signers: [[146; 20]].into(),
        jailed_until: [([147; 20], time(148))].into(),
        last_manual_unjail: [([149; 20], time(150))].into(),
        retired_signers: [[151; 20]].into(),
        retired_signer_owners: [([151; 20], [152; 20])].into(),
        retired_signer_rounds: [([151; 20], 153)].into(),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use l1_shared::chain_ext::TESTNET_ADDRESSES;

    const VALIDATOR: Address = [9; 20];
    const SIGNER: Address = [7; 20];

    fn day(days: i32) -> JailingTime {
        JailingTime::new(739_252 + days, 0, 0)
    }

    fn profile() -> ValidatorProfileInput {
        ValidatorProfileInput {
            node_ip: [8, 8, 8, 8],
            name: "name".into(),
            description: "text".into(),
            commission_bps: 500,
            disable_delegations: false,
            signer: SIGNER,
        }
    }

    fn register(initial_wei: u64) -> Request {
        Request::Register { profile: profile(), initial_wei, skip_jail: true }
    }

    fn change(patch: ValidatorProfilePatch) -> Request {
        Request::Change { patch, skip_jail: true }
    }

    struct State {
        validators: ValidatorLifecycleState,
        stakes: DelegationState,
        queue: WithdrawalQueueState,
        epochs: EpochTracker,
        chain: StakingChain,
        native_token: bool,
    }

    impl State {
        /// `validator` has 100 and may register with 50.
        fn new(validator: Address) -> Self {
            Self {
                validators: ValidatorLifecycleState { allowlist: [validator].into(), ..Default::default() },
                stakes: DelegationState { self_delegation_requirement: 50, ..Default::default() },
                epochs: EpochTracker::in_epoch(5),
                queue: WithdrawalQueueState { user_balances: [(validator, 100)].into(), ..Default::default() },
                chain: StakingChain::Testnet,
                native_token: true,
            }
        }

        fn registered(validator: Address) -> Self {
            let mut state = Self::new(validator);
            assert_eq!(state.run(day(0), validator, register(60)), Ok(()));
            state
        }

        fn try_run(&mut self, now: JailingTime, user: Address, request: Request) -> Result<Result<(), u16>, String> {
            let Self { validators, stakes, queue, epochs, chain, native_token } = self;
            let context = Context { stakes, queue, epochs, chain: *chain, now, native_token: *native_token };
            run(validators, context, user, request)
        }

        fn run(&mut self, now: JailingTime, user: Address, request: Request) -> Result<(), u16> {
            self.try_run(now, user, request).unwrap()
        }
    }

    #[test]
    fn a_registration_makes_a_validator_with_stake_of_its_own() {
        let mut state = State::registered(VALIDATOR);
        assert_eq!(state.queue.user_balances[&VALIDATOR], 40);
        assert_eq!(state.stakes.user_delegations[&VALIDATOR][&VALIDATOR].amount, 60);
        assert_eq!(state.stakes.active_stakes[&VALIDATOR].current_stake, 60);
        assert_eq!(state.stakes.validators[&VALIDATOR].registered_at, day(0));
        assert_eq!(state.validators.validators[&VALIDATOR].profile, profile());
        assert!(state.validators.jailed_signers.is_empty());
        // What is lent or belongs to the chain does not stay.
        assert!(state.stakes.user_balances.is_empty() && !state.stakes.native_token_exists);
        assert!(state.validators.private_ip_exempt.is_empty() && state.validators.protected_validators.is_empty());

        state.stakes.self_delegation_requirement = 0;
        assert_eq!(state.run(day(1), VALIDATOR, register(0)), Err(0x97));

        // Without the flag of the action, the signer begins in jail.
        let mut state = State::new(VALIDATOR);
        let request = Request::Register { profile: profile(), initial_wei: 60, skip_jail: false };
        assert_eq!(state.run(day(0), VALIDATOR, request), Ok(()));
        assert_eq!(state.validators.jailed_signers, [SIGNER].into());
    }

    #[test]
    fn registrations_are_refused_with_the_tags_of_node_115() {
        let mut state = State::new(VALIDATOR);
        assert_eq!(state.run(day(0), SIGNER, register(60)), Err(0x98));
        assert_eq!(state.run(day(0), VALIDATOR, register(u64::MAX)), Err(0x154));
        assert_eq!(state.run(day(0), VALIDATOR, register(49)), Err(0x145));
        assert_eq!(state.run(day(0), VALIDATOR, register(101)), Err(0x10b));
        state.queue.queue_withdrawal(StakingChain::Testnet, day(0), VALIDATOR, 41).unwrap();
        assert_eq!(state.run(day(0), VALIDATOR, register(60)), Err(0x10b));
        state.native_token = false;
        assert_eq!(state.run(day(0), VALIDATOR, register(50)), Err(0x10a));
        state.native_token = true;
        let disabled = ValidatorProfileInput { disable_delegations: true, ..profile() };
        let request = Request::Register { profile: disabled, initial_wei: 50, skip_jail: true };
        assert_eq!(state.run(day(0), VALIDATOR, request), Err(0x10c));
        // Nobody gets as far as the list of validators to unregister.
        for user in [VALIDATOR, SIGNER] {
            assert_eq!(state.run(day(0), user, Request::Unregister), Err(0x92));
        }
        state.chain = StakingChain::Local;
        assert_eq!(state.run(day(0), VALIDATOR, register(50)), Err(0x92));
        assert!(state.validators.validators.is_empty() && state.stakes.validators.is_empty());
        assert_eq!(state.queue.user_balances[&VALIDATOR], 100);
    }

    #[test]
    fn a_registration_stands_when_its_stake_is_refused() {
        let mut state = State::new(VALIDATOR);
        state.epochs = EpochTracker::default();
        assert_eq!(state.run(day(0), VALIDATOR, register(60)), Ok(()));
        assert!(state.validators.validators.contains_key(&VALIDATOR));
        assert_eq!((state.queue.user_balances[&VALIDATOR], state.stakes.user_total_delegated(&VALIDATOR)), (100, 0));
    }

    #[test]
    fn only_addresses_of_the_chain_may_have_a_private_ip() {
        for (validator, result) in [(VALIDATOR, Err(0x12f)), (TESTNET_ADDRESSES[0], Ok(()))] {
            let mut state = State::new(validator);
            let private = ValidatorProfileInput { node_ip: [10, 0, 0, 1], ..profile() };
            let request = Request::Register { profile: private, initial_wei: 60, skip_jail: true };
            assert_eq!(state.run(day(0), validator, request), result);
        }
    }

    #[test]
    fn a_changed_profile_reaches_the_delegations_and_retires_the_signer() {
        let mut state = State::registered(VALIDATOR);
        let closed = || ValidatorProfilePatch { disable_delegations: Some(true), ..Default::default() };
        assert_eq!(state.run(day(1), VALIDATOR, change(closed())), Ok(()));
        assert!(state.stakes.validators[&VALIDATOR].profile_disabled);
        assert_eq!(state.validators.validators[&VALIDATOR].profile.name, "name");

        state.validators.allowlist.insert(SIGNER);
        assert_eq!(state.run(day(1), SIGNER, change(closed())), Err(0x95));
        state.validators.allowlist.remove(&SIGNER);
        assert_eq!(state.run(day(1), SIGNER, change(closed())), Err(0x98));

        state.validators.set_profile_cooldowns(86_400.0, 0.0);
        let signer = |n| ValidatorProfilePatch { signer: Some([n; 20]), ..Default::default() };
        assert_eq!(state.run(day(1), VALIDATOR, change(signer(6))), Ok(()));
        assert_eq!(state.validators.retired_signer_owners, [(SIGNER, VALIDATOR)].into());
        // The round of the last row, and not the epoch.
        assert_eq!(state.validators.retired_signer_rounds, [(SIGNER, 6)].into());
        assert!(state.validators.jailed_signers.contains(&SIGNER));
        assert_eq!(state.run(day(1), VALIDATOR, change(signer(5))), Err(0x135));
        assert_eq!(state.run(day(2), VALIDATOR, change(signer(7))), Err(0x134));
        assert_eq!(state.run(day(2), VALIDATOR, change(signer(5))), Ok(()));
    }

    #[test]
    fn one_address_of_the_chain_waits_for_the_jail_of_another() {
        let [first, second, ..] = TESTNET_ADDRESSES;
        for (other, result) in [(second, Err(0x155)), ([8; 20], Ok(()))] {
            let mut state = State::registered(first);
            let jailed = RegisteredValidator {
                profile: ValidatorProfileInput { node_ip: [8, 8, 4, 4], signer: [6; 20], ..profile() },
                ..state.validators.validators[&first].clone()
            };
            state.validators.validators.insert(other, jailed);
            state.validators.jailed_signers.insert([6; 20]);
            let patch = ValidatorProfilePatch { signer: Some([5; 20]), ..Default::default() };
            assert_eq!(state.run(day(1), first, change(patch)), result);
        }
    }

    #[test]
    fn a_local_chain_has_no_lists() {
        let mut state = State::registered(VALIDATOR);
        state.chain = StakingChain::Local;
        let patch = ValidatorProfilePatch::default();
        assert_eq!(state.try_run(day(1), VALIDATOR, change(patch.clone())), Err("invalid chain".into()));
        assert_eq!(state.run(day(1), SIGNER, change(patch)), Err(0x98));
    }
}
