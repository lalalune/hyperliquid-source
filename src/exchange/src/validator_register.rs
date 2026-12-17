//! `CValidatorAction::Register` of node #115, from the user-admission lookup
//! through registration into its first ledger mutation, the self-delegation.
//!
//! Owner `0x2c77640..0x2c77ba5` (`l1/src/exchange/impl_user.rs:195:40`) and the
//! wrapper `0x2c6bad0..0x2c6bbed` it calls at `0x2c77af7`. The decision table in
//! `research/work-items/RE-010-node115-validator-register-self-delegation/vectors.tsv`
//! was derived by interpreting the target bytes; `tests/validator_register.rs`
//! replays every row through this module.
//!
//! Order and failure frontier:
//! 1. `Exchange+0x10e4 == 0` searches the `+0x1060` address set (miss or empty: `0x98`).
//! 2. Chain byte `+0xb9a == 0` gives `0x92`; `initial_wei >= 0x0ccc_cccc_cccc_cccc`
//!    gives `0x154` with the amount in word 8.
//! 3. When `initial_wei | requirement(+0x1090) != 0`: action flag `+0x50` gives
//!    `0x10c`; native-token byte `+0x80 == 0` gives `0x10a`; `initial_wei < requirement`
//!    gives `0x145`; the staking balance (slot `0x64e7f08`) below `initial_wei` gives `0x10b`.
//! 4. Registration (slot `0x64e7f10` -> `0x3c3d480`) returns its error record verbatim.
//! 5. A nonzero `initial_wei` enters the wrapper: the 32-bit tag at `+0x80` must equal 1
//!    (else `0x10a`), then slot `0x64e7e70` -> `0x3c34fd0` receives mode 2, flag word 0,
//!    the amount, the exchange time, the user as delegator and validator, and the chain.
//! 6. A wrapper failure is dropped by `0x2c94f00` and the owner still writes `0x1a2`:
//!    the registration survives without the self-delegation.
//!
//! No front-end check writes state. The pre-built `0x10a` records the owner and the
//! wrapper drop before their calls carry no payload and are not represented.

use std::collections::BTreeSet;

use node115_staking::{
    DelegationMode, DelegationState, JailingTime, StakingChain, ValidatorLifecycleState,
    ValidatorProfileInput, TAG_ACTION_DISABLED_ON_CHAIN, TAG_ACTION_OK, TAG_DELEGATIONS_DISABLED,
    TAG_INSUFFICIENT_BALANCE_DELEGATE, TAG_INVALID_INPUT_NUMBER, TAG_INVALID_VALIDATOR,
    TAG_NATIVE_TOKEN_MISSING, TAG_SELF_DELEGATION_INSUFFICIENT,
};

use crate::Address;

/// Exclusive bound tested at `0x2c778ac` (and again at `0x2c77ad2`).
pub const INITIAL_WEI_BOUND: u64 = 0x0ccc_cccc_cccc_cccc;
/// Mode word stored at `0x2c6bb5c` (`[rsp]` of the argument block).
pub const SELF_DELEGATION_MODE: u64 = 2;
/// Flag word stored at `0x2c6bb64` (`[rsp+8]`).
pub const SELF_DELEGATION_FLAG: u64 = 0;

/// Fields the register arm reads from the exchange and the action.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegisterRequest {
    /// `Exchange+0x10e4 != 0`: the address-set lookup is skipped.
    pub permissionless: bool,
    /// `Exchange+0xb9a`.
    pub chain: StakingChain,
    /// `Exchange+0x1090`.
    pub self_delegation_requirement: u64,
    /// `Exchange+0x80`: the owner tests its low byte, the wrapper all 32 bits against 1.
    pub native_token_tag: u32,
    /// `Exchange+0x60..0x6c`, copied whole into both staking calls.
    pub now: JailingTime,
    pub user: Address,
    /// Action byte `+0x50`.
    pub disable_delegations: bool,
    /// Action word `+0x58`.
    pub initial_wei: u64,
}

/// Argument block the wrapper builds for `0x3c34fd0`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DelegationCall {
    /// `+0x00`
    pub mode: u64,
    /// `+0x08`
    pub flag: u64,
    /// `+0x10`
    pub amount: u64,
    /// `+0x18..0x24`
    pub now: JailingTime,
    /// `+0x24`, the wrapper's third argument.
    pub from: Address,
    /// `+0x38`, the wrapper's fourth argument.
    pub to: Address,
    /// `+0x4c`
    pub chain: StakingChain,
}

/// The three staking calls of the register path.
pub trait RegisterStaking {
    /// Slot `0x64e7f08` -> `0x3c3b8e0`.
    fn available_balance(&mut self, user: &Address) -> u64;
    /// Slot `0x64e7f10` -> `0x3c3d480`; `Err` carries the record's tag.
    fn register(&mut self, request: &RegisterRequest) -> Result<(), u16>;
    /// Slot `0x64e7e70` -> `0x3c34fd0`; `Err` carries the record's tag.
    fn delegate(&mut self, call: &DelegationCall) -> Result<(), u16>;
}

/// What became of the self-delegation after a successful registration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelfDelegation {
    /// `initial_wei == 0`: the wrapper is not called (`0x2c77ade`).
    NotAttempted,
    Applied,
    /// The wrapper failed with this tag; its record was dropped.
    Discarded(u16),
}

/// Result written by the owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegisterOutcome {
    /// `0x1a2`.
    Registered(SelfDelegation),
    /// A front-end tag or the registration's error record.
    Rejected(u16),
    /// `0x154` with the amount stored at word 8.
    InvalidAmount(u64),
}

impl RegisterOutcome {
    pub const fn native_tag(self) -> u16 {
        match self {
            Self::Registered(_) => TAG_ACTION_OK,
            Self::Rejected(tag) => tag,
            Self::InvalidAmount(_) => TAG_INVALID_INPUT_NUMBER,
        }
    }
}

/// Wrapper `0x2c6bad0`.
pub fn self_delegate<S: RegisterStaking + ?Sized>(
    staking: &mut S,
    native_token_tag: u32,
    chain: StakingChain,
    now: JailingTime,
    from: Address,
    to: Address,
    amount: u64,
) -> Result<(), u16> {
    if native_token_tag != 1 {
        return Err(TAG_NATIVE_TOKEN_MISSING);
    }
    staking.delegate(&DelegationCall {
        mode: SELF_DELEGATION_MODE,
        flag: SELF_DELEGATION_FLAG,
        amount,
        now,
        from,
        to,
        chain,
    })
}

/// Register arm of the owner `0x2c77640`.
pub fn register_validator<S: RegisterStaking + ?Sized>(
    staking: &mut S,
    allowlist: &BTreeSet<Address>,
    request: &RegisterRequest,
) -> RegisterOutcome {
    if !request.permissionless && !allowlist.contains(&request.user) {
        return RegisterOutcome::Rejected(TAG_INVALID_VALIDATOR);
    }
    if request.chain == StakingChain::Local {
        return RegisterOutcome::Rejected(TAG_ACTION_DISABLED_ON_CHAIN);
    }
    let wei = request.initial_wei;
    if wei >= INITIAL_WEI_BOUND {
        return RegisterOutcome::InvalidAmount(wei);
    }
    if wei | request.self_delegation_requirement != 0 {
        if request.disable_delegations {
            return RegisterOutcome::Rejected(TAG_DELEGATIONS_DISABLED);
        }
        if request.native_token_tag as u8 == 0 {
            return RegisterOutcome::Rejected(TAG_NATIVE_TOKEN_MISSING);
        }
        if wei < request.self_delegation_requirement {
            return RegisterOutcome::Rejected(TAG_SELF_DELEGATION_INSUFFICIENT);
        }
        if staking.available_balance(&request.user) < wei {
            return RegisterOutcome::Rejected(TAG_INSUFFICIENT_BALANCE_DELEGATE);
        }
    }
    if let Err(tag) = staking.register(request) {
        return RegisterOutcome::Rejected(tag);
    }
    if wei == 0 {
        return RegisterOutcome::Registered(SelfDelegation::NotAttempted);
    }
    let user = request.user;
    match self_delegate(
        staking,
        request.native_token_tag,
        request.chain,
        request.now,
        user,
        user,
        wei,
    ) {
        Ok(()) => RegisterOutcome::Registered(SelfDelegation::Applied),
        Err(tag) => RegisterOutcome::Registered(SelfDelegation::Discarded(tag)),
    }
}

/// The staking calls served by the `node115-staking` models.
///
/// Registration goes to [`ValidatorLifecycleState::register_validator_live`],
/// whose merged front-end checks repeat the owner's with the same inputs and
/// which, like the register arm of `0x3c3d480`, creates the rows `0x3c34fd0`
/// reads in [`DelegationState`]: the `[state+0x10]` active row `{0, 0}`
/// (`0x4225b80`) and the `+0x288` runtime row with its flag clear, next to the
/// `+0xd0` profile's disable flag (see
/// `research/work-items/RE-010-node115-validator-registration-rows`). The
/// balance and the ledger mutation go to [`DelegationState`].
pub struct StakingModels<'a> {
    pub lifecycle: &'a mut ValidatorLifecycleState,
    pub delegation: &'a mut DelegationState,
    /// The profile fields of the action. Its `disable_delegations` is not
    /// used: `register` takes that flag from the request.
    pub profile: ValidatorProfileInput,
    pub skip_jail: bool,
}

impl RegisterStaking for StakingModels<'_> {
    fn available_balance(&mut self, user: &Address) -> u64 {
        self.delegation.available_to_delegate(user)
    }

    /// The profile `0x3cdd700` stores is the action clone's first 0x58 bytes, so
    /// its disable byte `+0x50` is the action byte `+0x50` the owner tests at
    /// `0x2c778c8` (clone `0x2cd8598`, primitive check `0x469b65a`; see
    /// `research/work-items/RE-010-node115-registration-profile-flag`).
    fn register(&mut self, request: &RegisterRequest) -> Result<(), u16> {
        let profile = ValidatorProfileInput {
            disable_delegations: request.disable_delegations,
            ..self.profile.clone()
        };
        self.lifecycle
            .register_validator_live(
                self.delegation,
                request.chain,
                request.now,
                request.user,
                profile,
                request.initial_wei,
                self.skip_jail,
            )
            .map_err(|error| error.native_tag())
    }

    fn delegate(&mut self, call: &DelegationCall) -> Result<(), u16> {
        let mode = DelegationMode::Delegate {
            no_lockup: call.flag & 1 != 0,
        };
        self.delegation
            .delegate_or_undelegate(call.chain, call.now, call.from, call.to, call.amount, mode)
            .map_err(|error| error.native_tag())
    }
}
