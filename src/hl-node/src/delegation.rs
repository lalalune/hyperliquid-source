//! `tokenDelegate`: stake given to a validator, and taken back.
//!
//! The rules are those of `node115_staking::delegation`. The validators, the
//! stake that a validator needs are part of the state, and nothing here changes
//! them. The epoch comes from [`EpochTracker`], and a state without one cannot
//! run the action.
//!
//! The free stake of users and their withdrawals stay in the withdrawal queue.
//! [`DelegationState`] has a place for both, which is empty between actions.

use action_wire::Address;
use info_api::response::extended::DelegationEntry;
use l1_shared::chain_ext::{ChainKind, is_chain_wrapper_address};
use node115_staking::delegation::{
    ActiveValidatorStake, DelegationState, EpochMinStake, StakingChain, UserDelegation,
    ValidatorDelegationInfo,
};
use node115_staking::jailing::JailingTime;
use node115_staking::withdrawal_queue::WithdrawalQueueState;

use crate::epochs::EpochTracker;
use crate::ledgers::{put, take};
use crate::spot_state::decimal;

pub(crate) type Time = (i32, (u32, u32));
type ValidatorRow = (Address, ((bool, bool), Time));
type UserRow = ((Address, Address), (u64, Time));
type EpochRow = ((Address, Address), (u64, (u64, u64)));

/// The fields of a `tokenDelegate`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Request {
    pub validator: Address,
    pub wei: u64,
    pub is_undelegate: bool,
}

/// `0x2c68bb0`, after the check of the native token. The outer error refuses the
/// block, and the inner one is a #115 tag.
pub(crate) fn run(
    state: &mut DelegationState,
    queue: &mut WithdrawalQueueState,
    epochs: &EpochTracker,
    chain: StakingChain,
    now: JailingTime,
    user: Address,
    request: Request,
) -> Result<Result<(), u16>, String> {
    let Request { validator, wei, is_undelegate } = request;
    // `0x46f40b0`. These never lose the minimum of their own stake.
    if is_undelegate && user == validator && state.validators.contains_key(&validator) {
        let kind = ChainKind::from_byte(chain as u8).ok_or("unknown chain")?;
        if is_chain_wrapper_address(kind, &validator)? {
            state.permanent_self_delegation_validators.insert(validator);
        }
    }
    let result = lend(state, queue, true, user, |state| {
        let history = Some((&epochs.history, epochs.current_round));
        state.handle_token_delegate_at(chain, now, user, validator, wei, is_undelegate.into(), history)
    });
    state.permanent_self_delegation_validators.clear();
    if state.add_overflow_alerts != 0 {
        return Err("the stake of a validator overflows".into());
    }
    Ok(result.map_err(|error| error.native_tag()))
}

/// Run `work` with the free stake, and what `user` withdraws, in `state`.
pub(crate) fn lend<T>(
    state: &mut DelegationState,
    queue: &mut WithdrawalQueueState,
    native_token: bool,
    user: Address,
    work: impl FnOnce(&mut DelegationState) -> T,
) -> T {
    state.native_token_exists = native_token;
    state.user_balances = std::mem::take(&mut queue.user_balances);
    state.pending_withdrawals = [(user, queue.pending_wei(&user))].into();
    let result = work(state);
    queue.user_balances = std::mem::take(&mut state.user_balances);
    state.pending_withdrawals.clear();
    state.native_token_exists = false;
    result
}

pub(crate) fn from_time(time: &JailingTime) -> Time {
    (time.major, (time.seconds, time.nanos))
}

pub(crate) fn to_time((major, (seconds, nanos)): Time) -> JailingTime {
    JailingTime { major, seconds, nanos }
}

/// The rows of `delegations` for `user`, by validator. `unit` is one native token.
/// Evidence: `research/work-items/RE-012-i3929-delegations-reply`.
pub(crate) fn rows(state: &DelegationState, user: &Address, unit: f64) -> Vec<DelegationEntry> {
    let row = |(validator, wei, locked_until_timestamp)| DelegationEntry {
        validator,
        amount: decimal(wei as f64 / unit),
        locked_until_timestamp,
    };
    stakes(state, user).map(row).collect()
}

/// Validator, wei and lock time in milliseconds of each stake of `user`, by validator (`0x3d6ff90`).
pub(crate) fn stakes(state: &DelegationState, user: &Address) -> impl Iterator<Item = (Address, u64, u64)> {
    let rows = state.user_delegations.get(user).into_iter().flatten();
    rows.map(|(validator, stake)| (*validator, stake.amount, unix_millis(&stake.locked_until)))
}

/// All stake that `user` has with validators. `0x4221a90` returns zero on
/// overflow. The check of a `tokenDelegate` saturates instead.
pub(crate) fn delegated(state: &DelegationState, user: &Address) -> u64 {
    let rows = state.user_delegations.get(user).into_iter().flatten();
    rows.map(|(_, stake)| stake.amount).try_fold(0, u64::checked_add).unwrap_or(0)
}

/// Whole milliseconds since 1970, and 0 before (`0x2364797..0x2364850`).
fn unix_millis(time: &JailingTime) -> u64 {
    let days = i64::from(time.major) - i64::from(JailingTime::EPOCH.major);
    let seconds = days * 86_400 + i64::from(time.seconds);
    (seconds * 1000 + i64::from(time.nanos / 1_000_000)).max(0) as u64
}

/// All zero bytes for the default.
pub(crate) fn encode(state: &DelegationState) -> Vec<u8> {
    let mut out = Vec::new();
    put(&mut out, state.current_epoch);
    put(&mut out, (state.self_delegation_requirement, state.min_self_delegation_for_delegations));
    let stakes = state.active_stakes.iter().map(|(v, s)| (*v, (s.epoch_min_stake, s.current_stake)));
    put(&mut out, stakes.collect::<Vec<_>>());
    let validators = state.validators.iter().map(|(validator, info)| {
        (*validator, ((info.profile_disabled, info.delegations_disabled), from_time(&info.registered_at)))
    });
    put(&mut out, validators.collect::<Vec<ValidatorRow>>());
    let users = state.user_delegations.iter().flat_map(|(user, rows)| {
        rows.iter().map(|(validator, d)| ((*user, *validator), (d.amount, from_time(&d.locked_until))))
    });
    put(&mut out, users.collect::<Vec<UserRow>>());
    let totals = state.validator_total_delegated.iter().map(|(v, total)| (*v, *total));
    put(&mut out, totals.collect::<Vec<_>>());
    let epochs = state.validator_delegators.iter().flat_map(|(validator, rows)| {
        rows.iter().map(|(user, e)| ((*validator, *user), (e.current, (e.epoch_min, e.last_epoch))))
    });
    put(&mut out, epochs.collect::<Vec<EpochRow>>());
    out
}

pub(crate) fn decode(input: &mut &[u8]) -> Result<DelegationState, String> {
    let mut state = DelegationState { current_epoch: take(input)?, ..Default::default() };
    (state.self_delegation_requirement, state.min_self_delegation_for_delegations) = take(input)?;
    for (validator, (epoch_min_stake, current_stake)) in take::<Vec<(Address, (u64, u64))>>(input)? {
        state.active_stakes.insert(validator, ActiveValidatorStake { epoch_min_stake, current_stake });
    }
    for (validator, ((profile_disabled, delegations_disabled), time)) in take::<Vec<ValidatorRow>>(input)? {
        let registered_at = to_time(time);
        let info = ValidatorDelegationInfo { profile_disabled, delegations_disabled, registered_at };
        state.validators.insert(validator, info);
    }
    for ((user, validator), (amount, until)) in take::<Vec<UserRow>>(input)? {
        let row = UserDelegation { amount, locked_until: to_time(until) };
        state.user_delegations.entry(user).or_default().insert(validator, row);
    }
    state.validator_total_delegated = take::<Vec<(Address, u64)>>(input)?.into_iter().collect();
    for ((validator, user), (current, (epoch_min, last_epoch))) in take::<Vec<EpochRow>>(input)? {
        let row = EpochMinStake { current, epoch_min, last_epoch };
        state.validator_delegators.entry(validator).or_default().insert(user, row);
    }
    Ok(state)
}

#[cfg(test)]
pub(crate) fn sample() -> DelegationState {
    let time = |n: i32| JailingTime { major: -n, seconds: 104, nanos: 105 };
    let info = |set| ValidatorDelegationInfo {
        profile_disabled: set,
        delegations_disabled: !set,
        registered_at: time(106),
    };
    DelegationState {
        current_epoch: Some(107),
        self_delegation_requirement: 108,
        min_self_delegation_for_delegations: 109,
        active_stakes: [([1; 20], ActiveValidatorStake { epoch_min_stake: 110, current_stake: 111 })].into(),
        validators: [([1; 20], info(true)), ([2; 20], info(false))].into(),
        user_delegations: [(
            [3; 20],
            [([1; 20], UserDelegation { amount: 112, locked_until: time(113) })].into(),
        )]
        .into(),
        validator_total_delegated: [([1; 20], 114), ([2; 20], 0)].into(),
        validator_delegators: [(
            [1; 20],
            [([3; 20], EpochMinStake { current: 115, epoch_min: 116, last_epoch: 117 })].into(),
        )]
        .into(),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use l1_shared::chain_ext::TESTNET_ADDRESSES;

    const USER: Address = [1; 20];
    const VALIDATOR: Address = [9; 20];
    const YEAR: u32 = 365;

    fn time(days: u32, seconds: u32) -> JailingTime {
        JailingTime::new(739_252 + days as i32, seconds, 0)
    }

    struct State {
        stakes: DelegationState,
        queue: WithdrawalQueueState,
        epochs: EpochTracker,
        chain: StakingChain,
    }

    impl State {
        /// `validator` is registered on day 0. Everyone has 100.
        fn new(validator: Address) -> Self {
            let info = ValidatorDelegationInfo {
                profile_disabled: false,
                delegations_disabled: false,
                registered_at: time(0, 0),
            };
            let stakes = DelegationState {
                self_delegation_requirement: 50,
                min_self_delegation_for_delegations: 40,
                active_stakes: [(validator, ActiveValidatorStake { epoch_min_stake: 7, current_stake: 7 })].into(),
                validators: [(validator, info)].into(),
                ..Default::default()
            };
            let queue = WithdrawalQueueState {
                user_balances: [(USER, 100), (validator, 100)].into(),
                ..Default::default()
            };
            Self { stakes, queue, epochs: EpochTracker::in_epoch(5), chain: StakingChain::Testnet }
        }

        fn run(&mut self, now: JailingTime, user: Address, validator: Address, wei: i64) -> Result<(), u16> {
            let request = Request { validator, wei: wei.unsigned_abs(), is_undelegate: wei < 0 };
            run(&mut self.stakes, &mut self.queue, &self.epochs, self.chain, now, user, request).unwrap()
        }
    }

    #[test]
    fn stake_moves_to_a_validator_and_back_after_the_lock() {
        let mut state = State::new(VALIDATOR);
        state.queue.queue_withdrawal(StakingChain::Testnet, time(0, 0), USER, 30).unwrap();
        // 30 of the 100 are on their way out.
        assert_eq!(state.run(time(0, 0), USER, VALIDATOR, 71), Err(0x10b));
        assert_eq!(state.run(time(0, 0), USER, VALIDATOR, 70), Ok(()));
        assert_eq!((state.queue.user_balances[&USER], state.queue.pending_wei(&USER)), (30, 30));
        assert_eq!(state.stakes.user_total_delegated(&USER), 70);
        assert_eq!(state.stakes.active_stakes[&VALIDATOR].current_stake, 77);
        assert_eq!(state.stakes.validator_delegators[&VALIDATOR][&USER].last_epoch, 5);
        let epochs = std::mem::take(&mut state.epochs);
        assert_eq!(state.run(time(0, 120), USER, VALIDATOR, -20), Err(0x9b));
        state.epochs = epochs;

        assert_eq!(state.run(time(0, 119), USER, VALIDATOR, -1), Err(0x10e));
        assert_eq!(state.run(time(0, 120), USER, VALIDATOR, -71), Err(0x10d));
        assert_eq!(state.run(time(0, 120), USER, VALIDATOR, -20), Ok(()));
        assert_eq!((state.queue.user_balances[&USER], state.stakes.user_total_delegated(&USER)), (50, 50));

        // What belongs to the queue does not stay here.
        let left = &state.stakes;
        assert!(left.user_balances.is_empty() && left.pending_withdrawals.is_empty());
        assert!(!left.native_token_exists && left.permanent_self_delegation_validators.is_empty());
    }

    #[test]
    fn validators_can_be_unknown_or_closed() {
        let mut state = State::new(VALIDATOR);
        assert_eq!(state.run(time(0, 0), USER, VALIDATOR, 0), Err(0x33));
        assert_eq!(state.run(time(0, 0), USER, [8; 20], 1), Err(0x95));
        assert_eq!(state.run(time(0, 0), USER, VALIDATOR, 10), Ok(()));
        let close: [fn(&mut ValidatorDelegationInfo); 2] =
            [|info| info.profile_disabled = true, |info| info.delegations_disabled = true];
        for close in close {
            let mut state = State {
                stakes: state.stakes.clone(),
                queue: state.queue.clone(),
                epochs: EpochTracker::in_epoch(5),
                ..state
            };
            close(state.stakes.validators.get_mut(&VALIDATOR).unwrap());
            assert_eq!(state.run(time(1, 0), USER, VALIDATOR, 1), Err(0x10c));
            assert_eq!(state.run(time(1, 0), USER, VALIDATOR, -10), Ok(()));
        }
    }

    #[test]
    fn a_validator_keeps_its_own_stake_for_a_year() {
        let exempt = TESTNET_ADDRESSES[0];
        for validator in [VALIDATOR, exempt] {
            let mut state = State::new(validator);
            assert_eq!(state.run(time(0, 0), validator, validator, 60), Ok(()));
            assert_eq!(state.run(time(YEAR, 0), validator, validator, -11), Err(0x145));
            assert_eq!(state.run(time(YEAR, 0), validator, validator, -10), Ok(()));
            // A year is 365.25 days. For some addresses it has no end.
            let late = state.run(time(YEAR, 21_601), validator, validator, -11);
            assert_eq!(late, if validator == exempt { Err(0x145) } else { Ok(()) });
            let closed = state.stakes.validators[&validator].delegations_disabled;
            // With less than 40 of its own, it takes no more.
            assert_eq!((late.is_ok(), closed), (validator != exempt, validator != exempt));
            assert!(state.stakes.permanent_self_delegation_validators.is_empty());
        }
    }

    #[test]
    fn a_local_chain_has_no_list_of_addresses() {
        let mut state = State::new(VALIDATOR);
        state.chain = StakingChain::Local;
        assert_eq!(state.run(time(0, 0), VALIDATOR, VALIDATOR, 60), Ok(()));
        let request = Request { validator: VALIDATOR, wei: 1, is_undelegate: true };
        let now = time(8, 0);
        let State { stakes, queue, epochs, chain } = &mut state;
        assert!(run(stakes, queue, epochs, *chain, now, VALIDATOR, request).is_err());
    }
}
