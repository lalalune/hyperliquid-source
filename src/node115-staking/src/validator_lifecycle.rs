//! Independently authored Rust reconstruction of node #115's validator
//! registration, profile/commission validation, signer/IP cooldowns, and
//! unregister rules:
//! - `0x2c77640..0x2c77ba5` (`CValidatorAction` front end)
//! - `0x3c3d480..0x3c3f412` (`c_staking_validator_lifecycle`, slot `0x64e7f10`)
//! - `0x3c3a700..0x3c3adf5` (`c_staking_validate_profile`)
//! - `0x469b540..0x469b725` (`ValidatorProfile::validate`, slot `0x64e9650`)
//! - `0x4225b80..0x4225c74` (`register_active_validator`)
//!
//! Backed by `research/work-items/RE-008-node115-staking-crate-map`.
//! Registration error precedence is backed by its `profile-precedence/` follow-up.
//! Stateful profile checks and signer retirement are backed by `profile-conflicts/`.
//! The signer-change guard is backed by `protected-signer/`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use crate::delegation::StakingChain;
use crate::jailing::{Address, JailingAction, JailingError, JailingTime, record_jail, submit_vote};
use crate::snapshot::{history::StakeHistory, membership::StakeRow};

/// Native tags from `0x2c77640`, `0x3c3d480`, `0x3c3a700`, `0x469b540`, `0x4225b80`.
pub const TAG_ACTION_DISABLED_ON_CHAIN: u16 = 0x092; // 146
pub const TAG_TOO_MANY_VALIDATORS: u16 = 0x096; // 150
pub const TAG_VALIDATOR_ALREADY_REGISTERED: u16 = 0x097; // 151
pub const TAG_INVALID_VALIDATOR: u16 = 0x098; // 152
pub const TAG_VALIDATOR_IP_NOT_GLOBAL: u16 = 0x12f; // 303
pub const TAG_VALIDATOR_NAME_LEN: u16 = 0x130; // 304
pub const TAG_VALIDATOR_DESC_LEN: u16 = 0x131; // 305
pub const TAG_VALIDATOR_COMMISSION_INVALID: u16 = 0x132; // 306
pub const TAG_VALIDATOR_IP_ALREADY_USED: u16 = 0x133; // 307
pub const TAG_VALIDATOR_SIGNER_ALREADY_USED: u16 = 0x134; // 308
pub const TAG_VALIDATOR_RECENT_SIGNER_OR_IP_CHANGE: u16 = 0x135; // 309
pub const TAG_OTHER_VALIDATOR_RECENT_SIGNER_OR_IP_CHANGE: u16 = 0x136; // 310
pub const TAG_VALIDATOR_SIGNER_ADDRESS_CONFLICT: u16 = 0x137; // 311
pub const TAG_CANNOT_UNREGISTER_WITH_DELEGATIONS: u16 = 0x144; // 324
pub const TAG_INVALID_INPUT_NUMBER: u16 = 0x154; // 340
pub const TAG_INVALID_INPUT: u16 = 0x155; // 341

pub const TAG_PROFILE_INPUT_TOO_LONG: u16 = 0x158;

/// Verified bounds from `0x2c778a2`, `0x3c3d5d3`, and `0x469b5ee..0x469b64b`.
pub const MAX_REGISTERED_VALIDATORS: usize = 1_000; // cmp [rsi+0xe8], 0x3e7; jbe
pub const MAX_INITIAL_WEI: u64 = 0x0ccc_cccc_cccc_cccb; // < 0xccccccccccccccc
pub const VALIDATOR_NAME_MIN_LEN: usize = 1;
pub const VALIDATOR_NAME_MAX_LEN: usize = 50; // 0x32
pub const VALIDATOR_DESC_MIN_LEN: usize = 1;
pub const VALIDATOR_DESC_MAX_LEN: usize = 1_000; // 0x3e8
pub const MAX_COMMISSION_BPS: u64 = 10_000; // 0x2710 (100%)
pub const MAX_COMMISSION_INCREASE_BPS: u64 = 100; // < 0x65 (1%)

/// Errors from the action front end, lifecycle, profile wrapper/primitive, and active map.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValidatorLifecycleError {
    ActionDisabledOnChain,
    UnknownValidator,
    TooManyValidators,
    ValidatorAlreadyRegistered,
    InvalidValidator,
    NativeTokenMissing,
    InsufficientBalanceToDelegate,
    DelegationsDisabled,
    SelfDelegationInsufficient,
    InvalidInputNumber,
    ProfileInputTooLong { len: usize },
    InvalidInput,
    IpAddressNotGlobal,
    NameLengthOutOfRange { len: usize },
    DescriptionLengthOutOfRange { len: usize },
    CommissionInvalid { commission_bps: u64 },
    IpAddressAlreadyUsed,
    SignerAlreadyUsed,
    SignerValidatorAddressConflict,
    ValidatorSignerOrIpChangedRecently,
    OtherValidatorSignerOrIpChangedRecently,
    CannotUnregisterWithDelegations { total_delegated: u64 },
}

impl ValidatorLifecycleError {
    pub const fn native_tag(self) -> u16 {
        match self {
            Self::ActionDisabledOnChain => TAG_ACTION_DISABLED_ON_CHAIN,
            Self::UnknownValidator => crate::delegation::TAG_UNKNOWN_VALIDATOR,
            Self::TooManyValidators => TAG_TOO_MANY_VALIDATORS,
            Self::ValidatorAlreadyRegistered => TAG_VALIDATOR_ALREADY_REGISTERED,
            Self::InvalidValidator => TAG_INVALID_VALIDATOR,
            Self::NativeTokenMissing => crate::delegation::TAG_NATIVE_TOKEN_MISSING,
            Self::InsufficientBalanceToDelegate => {
                crate::delegation::TAG_INSUFFICIENT_BALANCE_DELEGATE
            }
            Self::DelegationsDisabled => crate::delegation::TAG_DELEGATIONS_DISABLED,
            Self::SelfDelegationInsufficient => {
                crate::delegation::TAG_SELF_DELEGATION_INSUFFICIENT
            }
            Self::ProfileInputTooLong { .. } => TAG_PROFILE_INPUT_TOO_LONG,
            Self::InvalidInputNumber => TAG_INVALID_INPUT_NUMBER,
            Self::InvalidInput => TAG_INVALID_INPUT,
            Self::IpAddressNotGlobal => TAG_VALIDATOR_IP_NOT_GLOBAL,
            Self::NameLengthOutOfRange { .. } => TAG_VALIDATOR_NAME_LEN,
            Self::DescriptionLengthOutOfRange { .. } => TAG_VALIDATOR_DESC_LEN,
            Self::CommissionInvalid { .. } => TAG_VALIDATOR_COMMISSION_INVALID,
            Self::IpAddressAlreadyUsed => TAG_VALIDATOR_IP_ALREADY_USED,
            Self::SignerAlreadyUsed => TAG_VALIDATOR_SIGNER_ALREADY_USED,
            Self::SignerValidatorAddressConflict => TAG_VALIDATOR_SIGNER_ADDRESS_CONFLICT,
            Self::ValidatorSignerOrIpChangedRecently => TAG_VALIDATOR_RECENT_SIGNER_OR_IP_CHANGE,
            Self::OtherValidatorSignerOrIpChangedRecently => {
                TAG_OTHER_VALIDATOR_RECENT_SIGNER_OR_IP_CHANGE
            }
            Self::CannotUnregisterWithDelegations { .. } => TAG_CANNOT_UNREGISTER_WITH_DELEGATIONS,
        }
    }
}

/// Exact IPv4 global-address predicate matching `0x469b54a..0x469b5e8` and `0x469b694..0x469b6e8`.
pub const fn is_global_ipv4(octets: [u8; 4]) -> bool {
    let [a, b, c, d] = octets;
    if a == 0 || a == 10 || a == 127 {
        return false;
    }
    if a == 169 && b == 254 {
        return false;
    }
    if a == 172 && (b & 0xf0) == 16 {
        return false;
    }
    if a == 192 && b == 168 {
        return false;
    }
    if a == 192 && b == 0 && c == 0 {
        return d == 9 || d == 10;
    }
    if a == 192 && b == 0 && c == 2 {
        return false;
    }
    if a == 198 && b == 51 && c == 100 {
        return false;
    }
    if a == 203 && b == 0 && c == 113 {
        return false;
    }
    if a == 255 && b == 255 && c == 255 && d == 255 {
        return false;
    }
    true
}

/// Validator profile fields checked by `0x469b540`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatorProfileInput {
    pub node_ip: [u8; 4],
    pub name: String,
    pub description: String,
    pub commission_bps: u64,
    pub disable_delegations: bool,
    pub signer: Address,
}

/// Fields supplied in the change arm of 0x3c3d480. An omitted field
/// inherits the current value. Explicit signer/IP inputs consume cooldowns.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ValidatorProfilePatch {
    pub node_ip: Option<[u8; 4]>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub commission_bps: Option<u64>,
    pub disable_delegations: Option<bool>,
    pub signer: Option<Address>,
}

impl From<ValidatorProfileInput> for ValidatorProfilePatch {
    fn from(profile: ValidatorProfileInput) -> Self {
        Self {
            node_ip: Some(profile.node_ip),
            name: Some(profile.name),
            description: Some(profile.description),
            commission_bps: Some(profile.commission_bps),
            disable_delegations: Some(profile.disable_delegations),
            signer: Some(profile.signer),
        }
    }
}

/// Reconstructs `0x469b540..0x469b725` (`ValidatorProfile::validate`, slot `0x64e9650`).
pub fn validate_validator_profile(
    profile: &ValidatorProfileInput,
    allow_private_ip: bool,
    previous_commission_bps: Option<u64>,
) -> Result<(), ValidatorLifecycleError> {
    if !allow_private_ip && !is_global_ipv4(profile.node_ip) {
        return Err(ValidatorLifecycleError::IpAddressNotGlobal);
    }
    let name_len = profile.name.len();
    if !(VALIDATOR_NAME_MIN_LEN..=VALIDATOR_NAME_MAX_LEN).contains(&name_len) {
        return Err(ValidatorLifecycleError::NameLengthOutOfRange { len: name_len });
    }
    let desc_len = profile.description.len();
    if !(VALIDATOR_DESC_MIN_LEN..=VALIDATOR_DESC_MAX_LEN).contains(&desc_len) {
        return Err(ValidatorLifecycleError::DescriptionLengthOutOfRange { len: desc_len });
    }
    if profile.commission_bps > MAX_COMMISSION_BPS {
        return Err(ValidatorLifecycleError::CommissionInvalid {
            commission_bps: profile.commission_bps,
        });
    }
    let prev = previous_commission_bps.unwrap_or(MAX_COMMISSION_BPS);
    if profile.commission_bps > prev && profile.commission_bps > MAX_COMMISSION_INCREASE_BPS {
        return Err(ValidatorLifecycleError::CommissionInvalid {
            commission_bps: profile.commission_bps,
        });
    }
    Ok(())
}

/// Stored validator record for [`ValidatorLifecycleState`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegisteredValidator {
    pub profile: ValidatorProfileInput,
    /// First timestamp in the +0x288 map value, independent of profile edits.
    pub registered_at: JailingTime,
    pub last_signer_or_ip_change: JailingTime,
    pub total_delegated: u64,
}

/// Stateful model of `0x2c77640` + `0x3c3d480` + `0x469b540` + `0x4225b80`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ValidatorLifecycleState {
    pub permissionless: bool,
    pub allowlist: BTreeSet<Address>,
    /// Owner keys returned by chain-set selector A `0x46f3fc0` (slot `0x64e5be8`). Its staking
    /// callers are the profile check `0x3c3a776` and the jailing body `0x3c3c260`: the vote-target
    /// exemption (`0x3c3c5ab`) and the manual-unjail exemption (`0x3c3cc04`) read this set, not
    /// [`Self::protected_validators`]. On Mainnet the two sets differ by one key
    /// (RE-008-i3928-protected-set-selectors-emulation).
    pub private_ip_exempt: BTreeSet<Address>,
    pub native_token_exists: bool,
    pub self_delegation_requirement: u64,
    pub per_validator_change_cooldown_secs: u64,
    pub global_change_cooldown_secs: u64,
    /// Nanosecond remainders set by set_profile_cooldowns.
    pub per_validator_change_cooldown_nanos: u32,
    pub global_change_cooldown_nanos: u32,
    /// State +0x350 (key `lsc`). Starts at the epoch: #115 deserializes an absent key as
    /// 1970-01-01T00:00:00 and 0x3c3d480 reads it without a presence test.
    pub last_global_signer_or_ip_change: JailingTime,
    pub validators: BTreeMap<Address, RegisteredValidator>,
    /// Active profiles whose imported +0x288 row is absent. Both inline
    /// timestamps are ignored for these keys until registration restores the row.
    pub missing_time_rows: BTreeSet<Address>,
    /// Owner keys returned by chain-set selector B `0x46f40b0` (slot `0x64e7e80`, or its inlined
    /// `cmp chain, 3` copies): the guard at `0x3c377b0`, `jail_validator` `0x3c35a10` and the signer
    /// weights `0x4224b30`. For Mainnet this is the selector-A set plus `66be52ec…98fd`.
    pub protected_validators: BTreeSet<Address>,
    /// Pending +0x98 votes by target signer, then voting signer.
    pub jail_votes: BTreeMap<Address, BTreeMap<Address, JailingTime>>,
    /// State +0x180, checked against current signers and written on retirement.
    pub jailed_signers: BTreeSet<Address>,
    /// State +0x1a8, retained on successful manual unjail.
    pub jailed_until: BTreeMap<Address, JailingTime>,
    /// State +0x1c8, indexed by signer independently of profile clocks.
    pub last_manual_unjail: BTreeMap<Address, JailingTime>,
    /// Membership in native state +0x1e8, including historical key-only inputs.
    pub retired_signers: BTreeSet<Address>,
    /// The owner at value +8 for imported full records and every retirement made here.
    pub retired_signer_owners: BTreeMap<Address, Address>,
    /// First word of +0x1e8 values. Missing for undated legacy inputs.
    pub retired_signer_rounds: BTreeMap<Address, u64>,
}

// 0x15ed960 converts representable nonnegative seconds to nearest-even
// nanoseconds. Its exceptional path scales to microseconds first.
fn profile_duration(seconds: f64) -> Duration {
    Duration::try_from_secs_f64(seconds).unwrap_or_else(|_| {
        let micros = (seconds * 1_000_000.0).round();
        let value = if micros.is_finite() {
            if micros < 0.0 || micros > u64::MAX as f64 {
                micros.clamp(0.0, u64::MAX as f64)
            } else {
                micros
            }
        } else {
            0.0
        };
        Duration::from_micros(value as u64)
    })
}

impl ValidatorLifecycleState {
    /// Import binary64 seconds from state +0x348 (local) and +0x340 (global).
    pub fn set_profile_cooldowns(&mut self, local: f64, global: f64) {
        let local = profile_duration(local);
        let global = profile_duration(global);
        self.per_validator_change_cooldown_secs = local.as_secs();
        self.per_validator_change_cooldown_nanos = local.subsec_nanos();
        self.global_change_cooldown_secs = global.as_secs();
        self.global_change_cooldown_nanos = global.subsec_nanos();
    }

    // Current profiles enforce signer uniqueness.
    fn signer_owner(&self, signer: Address) -> Option<&Address> {
        self.validators
            .iter()
            .find_map(|(owner, v)| (v.profile.signer == signer).then_some(owner))
    }

    /// Admitted action at 0x3c3c260. Weights are the effective signer
    /// map from 0x4224b30. Missing snapshot skips only the vote arm.
    pub fn apply_jailing_action(
        &mut self,
        signer: Address,
        now: JailingTime,
        action: JailingAction,
        weights: Option<&BTreeMap<Address, u64>>,
    ) -> Result<(), JailingError> {
        match action {
            JailingAction::ManualUnjail => return self.manual_unjail(signer, now),
            JailingAction::SelfJail => self.jail_signer(signer, None),
            JailingAction::VoteToJail { target, jail_until } => {
                // 0x3c3c401 compares the profile signer, not the map key.
                if let Some(weights) = weights
                    && self.is_peer_target(target)
                {
                    self.apply_peer_vote(signer, target, jail_until, weights);
                }
            }
        }
        Ok(())
    }

    /// Time-map passes of 0x3c35fe0, separate from vote cleanup and
    /// manual unjail. Retain future deadlines even for unjailed signers.
    pub fn prune_jail_times(&mut self, now: JailingTime) {
        crate::jailing::prune_jail_times(now, &mut self.jailed_until, &mut self.last_manual_unjail);
    }

    /// Manual action inside 0x3c3c260, after caller admission. The
    /// selector-A set (0x3c3cc04) contains owners, whereas both time maps use signers.
    pub fn manual_unjail(&mut self, signer: Address, now: JailingTime) -> Result<(), JailingError> {
        crate::jailing::manual_unjail(
            signer,
            now,
            self.retired_signers.contains(&signer)
                || self.retired_signer_owners.contains_key(&signer),
            || {
                self.private_ip_exempt.iter().any(|key| {
                    self.validators
                        .get(key)
                        .is_some_and(|v| v.profile.signer == signer)
                })
            },
            &mut self.jailed_signers,
            &self.jailed_until,
            &mut self.last_manual_unjail,
        )
    }

    fn permits_signer_change(&self, actor: &Address) -> bool {
        if !self.protected_validators.contains(actor) {
            return true;
        }
        let other_jailed = self.protected_validators.iter().any(|owner| {
            owner != actor
                && self.validators.get(owner).is_some_and(|validator| {
                    self.jailed_signers.contains(&validator.profile.signer)
                })
        });
        !other_jailed
            && !self.retired_signer_owners.values().any(|owner| {
                owner != actor && self.protected_validators.contains(owner)
            })
    }

    // 0x3c35a10 with a zero deadline discriminator. After successful
    // insertion the unique current signer resolves back to this owner.
    fn jail_current_signer(&mut self, owner: Address) {
        if self.permits_signer_change(&owner) {
            self.jailed_signers
                .insert(self.validators[&owner].profile.signer);
        }
    }

    /// Public entry point for `0x3c36ba0..0x3c374dd` (`CStaking::retire_signer`), recording
    /// `signer` in `jailed_signers` (`+0x180`) and upserting `(latest_round, owner)` in
    /// `retired_signers` (`+0x1e8`), stamping round `0` when `history` is empty (`0x3c36e72`).
    pub fn retire_signer_with_history(
        &mut self,
        signer: Address,
        owner: Address,
        history: Option<&StakeHistory<StakeRow>>,
    ) {
        self.retire_signer(signer, owner, history);
    }

    fn retire_signer(
        &mut self,
        signer: Address,
        owner: Address,
        history: Option<&StakeHistory<StakeRow>>,
    ) {
        if let Some(history) = history {
            self.retired_signer_rounds
                .insert(signer, history.latest_round().unwrap_or(0));
        } else {
            self.retired_signer_rounds.remove(&signer);
        }
        self.jailed_signers.insert(signer);
        self.retired_signers.insert(signer);
        self.retired_signer_owners.insert(signer, owner);
    }

    /// Logical state checks in `0x3c3a700`, assuming valid sorted native maps.
    fn validate_profile_in_state(
        &self,
        validator: Address,
        profile: &ValidatorProfileInput,
        previous_commission_bps: Option<u64>,
    ) -> Result<(), ValidatorLifecycleError> {
        let allow_private_ip = self.private_ip_exempt.contains(&validator);
        validate_validator_profile(profile, allow_private_ip, previous_commission_bps)?;

        // Native small-map insertion preserves full 20-byte key order, as does
        // its tree iterator. Checks are per row, not global passes by error.
        for (other_address, other) in &self.validators {
            if *other_address == validator {
                continue;
            }
            if profile.signer == *other_address || other.profile.signer == validator {
                return Err(ValidatorLifecycleError::SignerValidatorAddressConflict);
            }
            if profile.node_ip == other.profile.node_ip {
                return Err(ValidatorLifecycleError::IpAddressAlreadyUsed);
            }
            if profile.signer == other.profile.signer {
                return Err(ValidatorLifecycleError::SignerAlreadyUsed);
            }
        }
        // The native +0x1e8 lookup follows every active-profile row; a private
        // IP exemption affects only the primitive validation above.
        if self.retired_signers.contains(&profile.signer)
            || self.retired_signer_owners.contains_key(&profile.signer)
        {
            return Err(ValidatorLifecycleError::SignerAlreadyUsed);
        }
        Ok(())
    }

    /// Reconstructs `CValidatorAction::Register` (`0x2c77890..0x2c779e4` -> `0x3c3d480` -> `0x469b540` -> `0x4225b80`).
    #[allow(clippy::too_many_arguments)]
    pub fn register_validator(
        &mut self,
        chain: StakingChain,
        now: JailingTime,
        validator: Address,
        profile: ValidatorProfileInput,
        initial_wei: u64,
        available_balance: u64,
    ) -> Result<(), ValidatorLifecycleError> {
        self.register_validator_with_jail_flag(
            chain, now, validator, profile, initial_wei, available_balance, true,
        )
    }

    /// Registration action +0x60 controls jailing independently of the
    /// delegation flag. The flagless API preserves its previous skip behavior.
    #[allow(clippy::too_many_arguments)]
    pub fn register_validator_with_jail_flag(
        &mut self,
        chain: StakingChain,
        now: JailingTime,
        validator: Address,
        profile: ValidatorProfileInput,
        initial_wei: u64,
        available_balance: u64,
        skip_jail: bool,
    ) -> Result<(), ValidatorLifecycleError> {
        self.register_inner(
            chain,
            now,
            validator,
            profile,
            initial_wei,
            available_balance,
            skip_jail,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn register_inner(
        &mut self,
        chain: StakingChain,
        now: JailingTime,
        validator: Address,
        profile: ValidatorProfileInput,
        initial_wei: u64,
        available_balance: u64,
        skip_jail: bool,
        live: Option<&mut crate::DelegationState>,
    ) -> Result<(), ValidatorLifecycleError> {
        let (requirement, native_token_exists, cached_total) = match &live {
            Some(state) => (
                state.self_delegation_requirement,
                state.native_token_exists,
                state
                    .validator_total_delegated
                    .get(&validator)
                    .copied()
                    .unwrap_or(0),
            ),
            None => (
                self.self_delegation_requirement,
                self.native_token_exists,
                initial_wei,
            ),
        };
        if !self.permissionless && !self.allowlist.contains(&validator) {
            return Err(ValidatorLifecycleError::InvalidValidator);
        }
        if chain == StakingChain::Local {
            return Err(ValidatorLifecycleError::ActionDisabledOnChain);
        }
        if initial_wei > MAX_INITIAL_WEI {
            return Err(ValidatorLifecycleError::InvalidInputNumber);
        }
        if initial_wei != 0 || requirement != 0 {
            if profile.disable_delegations {
                return Err(ValidatorLifecycleError::DelegationsDisabled);
            }
            if !native_token_exists {
                return Err(ValidatorLifecycleError::NativeTokenMissing);
            }
            if initial_wei < requirement {
                return Err(ValidatorLifecycleError::SelfDelegationInsufficient);
            }
            if available_balance < initial_wei {
                return Err(ValidatorLifecycleError::InsufficientBalanceToDelegate);
            }
        }
        if self.validators.len() >= MAX_REGISTERED_VALIDATORS {
            return Err(ValidatorLifecycleError::TooManyValidators);
        }
        // Native 0x3c3d85f propagates profile errors before the duplicate check
        // at 0x3c3d911, so invalid profiles win even for registered addresses.
        self.validate_profile_in_state(validator, &profile, None)?;
        if let Some(state) = live {
            state.insert_active_stake(validator)?;
            state.validators.insert(
                validator,
                crate::ValidatorDelegationInfo {
                    profile_disabled: profile.disable_delegations,
                    delegations_disabled: false,
                    registered_at: now,
                },
            );
        } else if self.validators.contains_key(&validator) {
            return Err(ValidatorLifecycleError::ValidatorAlreadyRegistered);
        }

        self.validators.insert(
            validator,
            RegisteredValidator {
                profile,
                registered_at: now,
                // 0x3c3d9c0 initializes row +0xc to packed 1970-001 at midnight.
                last_signer_or_ip_change: JailingTime::new(719_163, 0, 0),
                total_delegated: cached_total,
            },
        );
        self.missing_time_rows.remove(&validator);
        // 0x3c3f01e follows both the active profile and time row writes.
        if !skip_jail {
            self.jail_current_signer(validator);
        }
        Ok(())
    }

    /// Inner lifecycle change with all profile fields supplied.
    pub fn change_profile(
        &mut self,
        now: JailingTime,
        validator: Address,
        new_profile: ValidatorProfileInput,
    ) -> Result<(), ValidatorLifecycleError> {
        self.patch_profile(now, validator, new_profile.into())
    }

    /// Apply supplied fields, then validate the entire merged profile.
    pub fn patch_profile(
        &mut self,
        now: JailingTime,
        validator: Address,
        patch: ValidatorProfilePatch,
    ) -> Result<(), ValidatorLifecycleError> {
        self.patch_profile_with_jail_flag(now, validator, patch, true)
    }

    /// Native +0x4d suppresses the jail call when set. The convenience
    /// methods without a flag preserve their previous skip behavior.
    pub fn patch_profile_with_jail_flag(
        &mut self,
        now: JailingTime,
        validator: Address,
        patch: ValidatorProfilePatch,
        skip_jail: bool,
    ) -> Result<(), ValidatorLifecycleError> {
        self.patch_profile_with_history(now, validator, patch, skip_jail, None)
    }

    /// Supply the live history to date retirement. An empty store stamps
    /// zero at 0x3c36e72. With no history input the stamp is unknown.
    pub fn patch_profile_with_history(
        &mut self,
        now: JailingTime,
        validator: Address,
        patch: ValidatorProfilePatch,
        skip_jail: bool,
        history: Option<&StakeHistory<StakeRow>>,
    ) -> Result<(), ValidatorLifecycleError> {
        if !self.permissionless && !self.allowlist.contains(&validator) {
            return Err(ValidatorLifecycleError::InvalidValidator);
        }
        // 0x3c3d578 precedes even the active-map lookup. The numeric
        // ceiling coincides with the initial stake limit.
        if patch.commission_bps.is_some_and(|bps| bps > MAX_INITIAL_WEI) {
            return Err(ValidatorLifecycleError::InvalidInputNumber);
        }
        let existing = self
            .validators
            .get(&validator)
            .ok_or(ValidatorLifecycleError::UnknownValidator)?;
        // 0x3c3e161 and 0x3c3e2fc guard supplied strings before the
        // stricter 50-byte name limit in the profile primitive.
        for (field, limit) in [(&patch.name, 100), (&patch.description, 1_000)] {
            if let Some(value) = field {
                let len = value.len();
                if len > limit {
                    return Err(ValidatorLifecycleError::ProfileInputTooLong { len });
                }
            }
        }
        // 0x3c3e970 checks the flags saved before the fallback selections.
        let check_clocks = patch.signer.is_some() || patch.node_ip.is_some();
        let old = &existing.profile;
        let new_profile = ValidatorProfileInput {
            node_ip: patch.node_ip.unwrap_or(old.node_ip),
            name: patch.name.unwrap_or_else(|| old.name.clone()),
            description: patch.description.unwrap_or_else(|| old.description.clone()),
            commission_bps: patch.commission_bps.unwrap_or(old.commission_bps),
            disable_delegations: patch.disable_delegations.unwrap_or(old.disable_delegations),
            signer: patch.signer.unwrap_or(old.signer),
        };
        let prev_commission = existing.profile.commission_bps;
        let old_signer = existing.profile.signer;
        let signer_changed = old_signer != new_profile.signer;

        self.validate_profile_in_state(validator, &new_profile, Some(prev_commission))?;

        if signer_changed && !self.permits_signer_change(&validator) {
            return Err(ValidatorLifecycleError::InvalidInput);
        }

        if check_clocks {
            // 0x3c3eb40 branches to 0x3c3f063 before either deadline.
            if self.missing_time_rows.contains(&validator) {
                return Err(ValidatorLifecycleError::InvalidInput);
            }
            let last_val_change = existing.last_signer_or_ip_change;
            let val_unlock = last_val_change.cooldown_deadline(
                self.per_validator_change_cooldown_secs,
                self.per_validator_change_cooldown_nanos,
            );
            if val_unlock > now {
                return Err(ValidatorLifecycleError::ValidatorSignerOrIpChangedRecently);
            }
            // 0x3c3ebb9/0x3c3ebc3 load +0x350..+0x35c unconditionally.
            let global_unlock = self.last_global_signer_or_ip_change.cooldown_deadline(
                self.global_change_cooldown_secs,
                self.global_change_cooldown_nanos,
            );
            if global_unlock > now {
                return Err(ValidatorLifecycleError::OtherValidatorSignerOrIpChangedRecently);
            }
            self.last_global_signer_or_ip_change = now;
        }

        if let Some(entry) = self.validators.get_mut(&validator) {
            entry.profile = new_profile;
            if check_clocks {
                entry.last_signer_or_ip_change = now;
            }
        }
        // 0x3c3e9d2 checks presence even for a repeated address.
        if patch.node_ip.is_some() && !skip_jail {
            self.jail_current_signer(validator);
        }
        // 0x3c3ea31 skips retirement when all 20 signer bytes are unchanged.
        // Only a successful signer change reaches 0x3c36ba0 via 0x3c3ea49.
        if signer_changed {
            self.retire_signer(old_signer, validator, history);
        }
        Ok(())
    }

    /// The change arm of the action entry `0x2c77640`, then the lifecycle step.
    /// A new signer is looked up and checked, then an IP address on chain 0 is
    /// refused, before any check in [`Self::patch_profile_with_history`].
    pub fn submit_profile_change(
        &mut self,
        chain: StakingChain,
        now: JailingTime,
        validator: Address,
        patch: ValidatorProfilePatch,
        skip_jail: bool,
        history: Option<&StakeHistory<StakeRow>>,
    ) -> Result<(), ValidatorLifecycleError> {
        if !self.permissionless && !self.allowlist.contains(&validator) {
            return Err(ValidatorLifecycleError::InvalidValidator);
        }
        if let Some(signer) = patch.signer {
            let current = self
                .validators
                .get(&validator)
                .ok_or(ValidatorLifecycleError::UnknownValidator)?
                .profile
                .signer;
            if current != signer && !self.permits_signer_change(&validator) {
                return Err(ValidatorLifecycleError::InvalidInput);
            }
        }
        if chain == StakingChain::Local && patch.node_ip.is_some() {
            return Err(ValidatorLifecycleError::ActionDisabledOnChain);
        }
        self.patch_profile_with_history(now, validator, patch, skip_jail, history)
    }

    /// Publish a successful profile change to the delegation view. The
    /// replacement at 0x3c3e9bc and the check at 0x3c35487 share the same
    /// +0xd0 profile. The separate +0x288 runtime disable flag survives.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_profile_change_live(
        &mut self,
        live: &mut crate::DelegationState,
        chain: StakingChain,
        now: JailingTime,
        owner: Address,
        patch: ValidatorProfilePatch,
        skip_jail: bool,
        history: &StakeHistory<StakeRow>,
    ) -> Result<(), ValidatorLifecycleError> {
        self.submit_profile_change(chain, now, owner, patch, skip_jail, Some(history))?;
        if let Some(info) = live.validators.get_mut(&owner) {
            info.profile_disabled = self.validators[&owner].profile.disable_delegations;
        }
        Ok(())
    }

    /// Reconstructs `0x3c3dacd..0x3c3dadc` unregister zero-delegation check (`0x144`).
    pub fn unregister_validator(
        &mut self,
        validator: Address,
    ) -> Result<(), ValidatorLifecycleError> {
        self.unregister_validator_with_history(validator, None)
    }

    /// Supply the live history to date retirement. An empty store stamps
    /// zero at 0x3c36e72. With no history input the stamp is unknown.
    pub fn unregister_validator_with_history(
        &mut self,
        validator: Address,
        history: Option<&StakeHistory<StakeRow>>,
    ) -> Result<(), ValidatorLifecycleError> {
        let entry = self
            .validators
            .get(&validator)
            .ok_or(ValidatorLifecycleError::UnknownValidator)?;
        if entry.total_delegated != 0 {
            return Err(ValidatorLifecycleError::CannotUnregisterWithDelegations {
                total_delegated: entry.total_delegated,
            });
        }
        let signer = entry.profile.signer;
        self.validators.remove(&validator);
        self.missing_time_rows.remove(&validator);
        // The native unregister arm calls the same retirement writer at
        // 0x3c3e77b; retaining membership prevents immediate signer reuse.
        self.retire_signer(signer, validator, history);
        Ok(())
    }
}

// 0x3d99000 swaps equal adjacent rows before compacting the vector.
// The last occurrence supplies the entire weight, never a sum.
#[inline(never)]
fn keep_last_signer_weight(rows: &mut Vec<(Address, u64)>) {
    rows.dedup_by(|next, prev| {
        if next.0 != prev.0 {
            return false;
        }
        std::mem::swap(next, prev);
        true
    });
}

impl ValidatorLifecycleState {
    /// Final projection in 0x4224b30 via 0x3dbfff0. A missing profile
    /// preserves the owner address, including newly added protected keys.
    pub fn signer_weights(
        &self,
        selected: &crate::snapshot::SelectedOwners,
    ) -> BTreeMap<Address, u64> {
        let mut rows: Vec<_> = selected
            .voting_weights(&self.protected_validators)
            .into_iter()
            .map(|(owner, weight)| {
                let signer = self
                    .validators
                    .get(&owner)
                    .map_or(owner, |v| v.profile.signer);
                (signer, weight)
            })
            .collect();
        rows.sort_by_key(|row| row.0);
        keep_last_signer_weight(&mut rows);
        rows.into_iter().collect()
    }

    /// Vote pass of 0x3c35fe0, before the jail and manual unjail clocks.
    pub fn prune_jail_votes(&mut self, now: JailingTime) {
        crate::jailing::prune_jail_votes(now, &mut self.jail_votes);
    }

    /// Peer vote at 0x3c3c552 after admission. Supply the selected rows
    /// of the exact epoch, or None for the missing lookup edge.
    pub fn vote_to_jail_from_snapshot(
        &mut self,
        voter: Address,
        target: Address,
        jail_until: JailingTime,
        selected: Option<&crate::snapshot::SelectedOwners>,
    ) {
        let Some(selected) = selected else {
            return;
        };
        if !self.is_peer_target(target) {
            return;
        }
        let weights = self.signer_weights(selected);
        self.apply_peer_vote(voter, target, jail_until, &weights);
    }

    // 0x3c3c5ab asks selector A, not B, so a Mainnet owner only in the B set can be voted on.
    fn is_peer_target(&self, target: Address) -> bool {
        self.signer_owner(target)
            .is_some_and(|owner| !self.private_ip_exempt.contains(owner))
    }

    fn apply_peer_vote(
        &mut self,
        voter: Address,
        target: Address,
        jail_until: JailingTime,
        weights: &BTreeMap<Address, u64>,
    ) {
        if let Some(median) = submit_vote(&mut self.jail_votes, voter, target, jail_until, weights)
        {
            // 0x3c3c97b reaches the guard only after the tracker drains.
            self.jail_signer(target, Some(median));
        }
    }

    // 0x3c35ddd checks the matched owner against selector B even for
    // a dated jail. A veto preserves both membership and the old deadline.
    fn jail_signer(&mut self, signer: Address, until: Option<JailingTime>) {
        if self
            .signer_owner(signer)
            .is_some_and(|owner| !self.permits_signer_change(owner))
        {
            return;
        }
        record_jail(
            &mut self.jailed_signers,
            &mut self.jailed_until,
            signer,
            until,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(b: u8) -> Address {
        [b; 20]
    }

    fn t(days: i32, secs: u32) -> JailingTime {
        JailingTime {
            major: 719_163 + days,
            seconds: secs,
            nanos: 0,
        }
    }

    fn good_profile(commission_bps: u64) -> ValidatorProfileInput {
        ValidatorProfileInput {
            node_ip: [8, 8, 8, 8],
            name: "AlphaVal".to_string(),
            description: "High-availability validator".to_string(),
            commission_bps,
            disable_delegations: false,
            signer: addr(0x11),
        }
    }

    #[test]
    fn ipv4_global_and_commission_rules_match_0x469b540() {
        assert!(is_global_ipv4([8, 8, 8, 8]));
        assert!(is_global_ipv4([192, 0, 0, 9]));
        assert!(is_global_ipv4([192, 0, 0, 10]));
        assert!(!is_global_ipv4([192, 0, 0, 8]));
        assert!(!is_global_ipv4([10, 0, 0, 1]));
        assert!(!is_global_ipv4([127, 0, 0, 1]));
        assert!(!is_global_ipv4([172, 16, 0, 1]));
        assert!(!is_global_ipv4([192, 168, 1, 1]));
        assert!(!is_global_ipv4([198, 51, 100, 1]));
        assert!(!is_global_ipv4([255, 255, 255, 255]));

        // Initial registration may set commission up to 10_000 bps (100%)
        validate_validator_profile(&good_profile(500), false, None).unwrap();
        assert_eq!(
            validate_validator_profile(&good_profile(10_001), false, None),
            Err(ValidatorLifecycleError::CommissionInvalid {
                commission_bps: 10_001,
            })
        );
        // Decreasing from 500 -> 200 is allowed
        validate_validator_profile(&good_profile(200), false, Some(500)).unwrap();
        // Increasing from 50 -> 100 (<= 1%) is allowed
        validate_validator_profile(&good_profile(100), false, Some(50)).unwrap();
        // Increasing from 50 -> 101 (> 1%) is rejected with 0x132
        assert_eq!(
            validate_validator_profile(&good_profile(101), false, Some(50)),
            Err(ValidatorLifecycleError::CommissionInvalid {
                commission_bps: 101,
            })
        );
    }

    #[test]
    fn register_cooldown_and_unregister_enforce_native_tags() {
        let mut st = ValidatorLifecycleState {
            permissionless: true,
            native_token_exists: true,
            self_delegation_requirement: 1_000,
            per_validator_change_cooldown_secs: 600,
            global_change_cooldown_secs: 120,
            ..Default::default()
        };

        // Local chain disabled (0x92)
        assert_eq!(
            st.register_validator(StakingChain::Local, t(1, 0), addr(1), good_profile(100), 1_000, 2_000),
            Err(ValidatorLifecycleError::ActionDisabledOnChain)
        );
        // Initial wei below min_self (0x145)
        assert_eq!(
            st.register_validator(StakingChain::Mainnet, t(1, 0), addr(1), good_profile(100), 999, 2_000),
            Err(ValidatorLifecycleError::SelfDelegationInsufficient)
        );
        // Register succeeds
        st.register_validator(StakingChain::Mainnet, t(1, 0), addr(1), good_profile(100), 1_000, 2_000)
            .unwrap();
        // Duplicate fails (0x97)
        assert_eq!(
            st.register_validator(StakingChain::Mainnet, t(1, 0), addr(1), good_profile(100), 1_000, 2_000),
            Err(ValidatorLifecycleError::ValidatorAlreadyRegistered)
        );
        // Unregister with active delegations fails (0x144)
        assert_eq!(
            st.unregister_validator(addr(1)),
            Err(ValidatorLifecycleError::CannotUnregisterWithDelegations {
                total_delegated: 1_000,
            })
        );

        st.change_profile(t(1, 0), addr(1), good_profile(100)).unwrap();
        // Changing IP before 600s cooldown fails with 0x135
        let mut moved = good_profile(100);
        moved.node_ip = [1, 1, 1, 1];
        assert_eq!(
            st.change_profile(t(1, 300), addr(1), moved.clone()),
            Err(ValidatorLifecycleError::ValidatorSignerOrIpChangedRecently)
        );
        // After 600s succeeds and records global change timestamp
        st.change_profile(t(1, 600), addr(1), moved).unwrap();

        // Second validator changing IP within 120s of validator 1's change fails with 0x136
        let mut second_profile = good_profile(100);
        second_profile.signer = addr(0x22);
        st.register_validator(
            StakingChain::Mainnet,
            t(0, 0),
            addr(2),
            second_profile.clone(),
            1_000,
            2_000,
        )
        .unwrap();
        let mut moved2 = second_profile;
        moved2.node_ip = [9, 9, 9, 9];
        assert_eq!(
            st.change_profile(t(1, 650), addr(2), moved2),
            Err(ValidatorLifecycleError::OtherValidatorSignerOrIpChangedRecently)
        );

        // Clearing delegations permits unregister
        st.validators.get_mut(&addr(1)).unwrap().total_delegated = 0;
        st.unregister_validator(addr(1)).unwrap();
        assert!(!st.validators.contains_key(&addr(1)));
    }
}

impl crate::DelegationState {
    /// Active map removal called at 0x3c3df4e. Absence is tolerated.
    #[inline(never)]
    fn remove_active_stake(&mut self, owner: &Address) -> Option<crate::ActiveValidatorStake> {
        self.active_stakes.remove(owner)
    }
}

impl ValidatorLifecycleState {
    /// Unregister against live TokenDelegate state. The cached registration
    /// amount can be stale in either direction. The +0x110 row is read only.
    pub fn unregister_live(
        &mut self,
        owner: Address,
        live: &mut crate::DelegationState,
        history: &StakeHistory<StakeRow>,
    ) -> Result<(), ValidatorLifecycleError> {
        let total = live
            .validator_total_delegated
            .get(&owner)
            .copied()
            .unwrap_or(0);
        if total != 0 {
            return Err(ValidatorLifecycleError::CannotUnregisterWithDelegations {
                total_delegated: total,
            });
        }
        let signer = self
            .validators
            .get(&owner)
            .ok_or(ValidatorLifecycleError::UnknownValidator)?
            .profile
            .signer;
        live.remove_active_stake(&owner);
        self.validators.remove(&owner);
        live.validators.remove(&owner);
        self.missing_time_rows.remove(&owner);
        self.retire_signer(signer, owner, Some(history));
        Ok(())
    }
}

impl crate::DelegationState {
    /// 0x4225b80 enters the active map before the profile write.
    #[inline(never)]
    fn insert_active_stake(&mut self, owner: Address) -> Result<(), ValidatorLifecycleError> {
        match self.active_stakes.entry(owner) {
            std::collections::btree_map::Entry::Occupied(_) => {
                Err(ValidatorLifecycleError::ValidatorAlreadyRegistered)
            }
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert(crate::ActiveValidatorStake {
                    epoch_min_stake: 0,
                    current_stake: 0,
                });
                Ok(())
            }
        }
    }
}

impl ValidatorLifecycleState {
    /// Registration callee 0x3c3d480 (register arm) against live staking
    /// state, behind the merged front end of the owner 0x2c77640. Besides the
    /// lifecycle profile it creates the [state+0x10] active row {0, 0}
    /// (0x4225b80, 0x97 when present) and inserts or replaces the +0x288
    /// runtime row with its flag clear (0x3c3d9aa..0x3c3ee59), as interpreted in
    /// RE-010-node115-validator-registration-rows. No self-delegation is made.
    #[allow(clippy::too_many_arguments)]
    pub fn register_validator_live(
        &mut self,
        live: &mut crate::DelegationState,
        chain: StakingChain,
        now: JailingTime,
        owner: Address,
        profile: ValidatorProfileInput,
        initial_wei: u64,
        skip_jail: bool,
    ) -> Result<(), ValidatorLifecycleError> {
        let available = live.available_to_delegate(&owner);
        self.register_inner(
            chain,
            now,
            owner,
            profile,
            initial_wei,
            available,
            skip_jail,
            Some(live),
        )
    }

    /// 0x2c77a3c..0x2c77b83. Live balances and staking configuration
    /// supply the exchange inputs. If the delegation to self fails, 0x2c77b7e
    /// drops its error and 0x2c77a50 still reports success, so the
    /// registration stands without a stake.
    #[allow(clippy::too_many_arguments)]
    pub fn register_live(
        &mut self,
        live: &mut crate::DelegationState,
        chain: StakingChain,
        now: JailingTime,
        owner: Address,
        profile: ValidatorProfileInput,
        initial_wei: u64,
        skip_jail: bool,
    ) -> Result<(), u16> {
        self.register_live_at(live, chain, now, owner, profile, initial_wei, skip_jail, None)
    }

    /// Supply history and its query clock together for live execution.
    /// Only detached inputs use the pre-resolved current_epoch field.
    #[allow(clippy::too_many_arguments)]
    pub fn register_live_at(
        &mut self,
        live: &mut crate::DelegationState,
        chain: StakingChain,
        now: JailingTime,
        owner: Address,
        profile: ValidatorProfileInput,
        initial_wei: u64,
        skip_jail: bool,
        history: Option<(&StakeHistory<StakeRow>, u64)>,
    ) -> Result<(), u16> {
        self.register_validator_live(live, chain, now, owner, profile, initial_wei, skip_jail)
            .map_err(ValidatorLifecycleError::native_tag)?;
        if initial_wei != 0
            && live
                .handle_token_delegate_at(chain, now, owner, owner, initial_wei, 0, history)
                .is_ok()
        {
            // The detached API caches the initial amount. Mirror the actual
            // aggregate here only after the delegation write succeeds.
            self.validators.get_mut(&owner).unwrap().total_delegated =
                live.validator_total_delegated[&owner];
        }
        Ok(())
    }
}
