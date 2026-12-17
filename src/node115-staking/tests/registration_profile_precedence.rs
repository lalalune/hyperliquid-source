//! Registration rejection precedence from node #115's static control flow.
//!
//! Evidence: `research/work-items/RE-008-node115-staking-crate-map/profile-precedence/`.
//! The count guard at `0x3c3d5d3` precedes profile validation at `0x3c3d85f`;
//! the success branch at `0x3c3d869` gates the duplicate helper at `0x3c3d911`.
//! These tests run only the Rust reconstruction, never the captured executable.

use node115_staking::{
    Address, JailingTime, MAX_COMMISSION_BPS, MAX_INITIAL_WEI, MAX_REGISTERED_VALIDATORS,
    RegisteredValidator, StakingChain, ValidatorLifecycleError, ValidatorLifecycleState,
    ValidatorProfileInput,
};

const VALIDATOR: Address = [0x22; 20];
const NOW: JailingTime = JailingTime {
    major: 10,
    seconds: 200,
    nanos: 300,
};

fn valid_profile() -> ValidatorProfileInput {
    ValidatorProfileInput {
        node_ip: [8, 8, 8, 8],
        name: "Validator".into(),
        description: "Registration precedence fixture".into(),
        commission_bps: 100,
        disable_delegations: false,
        signer: [0x33; 20],
    }
}

fn registered_state() -> ValidatorLifecycleState {
    let mut state = ValidatorLifecycleState {
        permissionless: true,
        native_token_exists: true,
        ..Default::default()
    };
    state
        .register_validator(StakingChain::Mainnet, NOW, VALIDATOR, valid_profile(), 0, 0)
        .unwrap();
    state
}

fn assert_rejected(
    state: &mut ValidatorLifecycleState,
    profile: ValidatorProfileInput,
    expected_error: ValidatorLifecycleError,
    expected_tag: u16,
    chain: StakingChain,
    initial_wei: u64,
    available_balance: u64,
) {
    let before = state.clone();
    let error = state
        .register_validator(
            chain,
            NOW,
            VALIDATOR,
            profile,
            initial_wei,
            available_balance,
        )
        .unwrap_err();
    assert_eq!(error, expected_error);
    assert_eq!(error.native_tag(), expected_tag);
    assert_eq!(*state, before, "rejected registration changed state");
}

#[test]
fn invalid_duplicate_profiles_return_profile_errors_without_mutation() {
    let mut private_ip = valid_profile();
    private_ip.node_ip = [127, 0, 0, 1];
    let mut empty_name = valid_profile();
    empty_name.name.clear();
    let mut long_name = valid_profile();
    long_name.name = "n".repeat(51);
    let mut empty_description = valid_profile();
    empty_description.description.clear();
    let mut long_description = valid_profile();
    long_description.description = "d".repeat(1_001);
    let mut excessive_commission = valid_profile();
    excessive_commission.commission_bps = 10_001;

    // Exact profile tags from 0x469b540..0x469b725 must beat duplicate tag 0x97.
    for (profile, error, tag) in [
        (
            private_ip,
            ValidatorLifecycleError::IpAddressNotGlobal,
            0x12f,
        ),
        (
            empty_name,
            ValidatorLifecycleError::NameLengthOutOfRange { len: 0 },
            0x130,
        ),
        (
            long_name,
            ValidatorLifecycleError::NameLengthOutOfRange { len: 51 },
            0x130,
        ),
        (
            empty_description,
            ValidatorLifecycleError::DescriptionLengthOutOfRange { len: 0 },
            0x131,
        ),
        (
            long_description,
            ValidatorLifecycleError::DescriptionLengthOutOfRange { len: 1_001 },
            0x131,
        ),
        (
            excessive_commission,
            ValidatorLifecycleError::CommissionInvalid {
                commission_bps: 10_001,
            },
            0x132,
        ),
    ] {
        assert_rejected(
            &mut registered_state(),
            profile,
            error,
            tag,
            StakingChain::Mainnet,
            0,
            0,
        );
    }
}

#[test]
fn multiple_profile_failures_preserve_profile_check_order() {
    let mut state = registered_state();
    let mut profile = valid_profile();
    profile.node_ip = [10, 0, 0, 1];
    profile.name.clear();
    profile.description.clear();
    profile.commission_bps = 10_001;

    for (error, tag) in [
        (ValidatorLifecycleError::IpAddressNotGlobal, 0x12f),
        (
            ValidatorLifecycleError::NameLengthOutOfRange { len: 0 },
            0x130,
        ),
        (
            ValidatorLifecycleError::DescriptionLengthOutOfRange { len: 0 },
            0x131,
        ),
        (
            ValidatorLifecycleError::CommissionInvalid {
                commission_bps: 10_001,
            },
            0x132,
        ),
    ] {
        assert_rejected(
            &mut state,
            profile.clone(),
            error,
            tag,
            StakingChain::Mainnet,
            0,
            0,
        );
        match error {
            ValidatorLifecycleError::IpAddressNotGlobal => profile.node_ip = [8, 8, 4, 4],
            ValidatorLifecycleError::NameLengthOutOfRange { .. } => profile.name = "V".into(),
            ValidatorLifecycleError::DescriptionLengthOutOfRange { .. } => {
                profile.description = "D".into();
            }
            ValidatorLifecycleError::CommissionInvalid { .. } => {}
            _ => unreachable!(),
        }
    }
}

#[test]
fn valid_duplicate_does_not_replace_the_existing_validator() {
    let mut profile = valid_profile();
    profile.name = "Replacement".into();
    profile.description = "New profile at the same address".into();
    profile.node_ip = [8, 8, 4, 4];
    profile.commission_bps = MAX_COMMISSION_BPS;
    profile.signer = [0x44; 20];
    assert_rejected(
        &mut registered_state(),
        profile,
        ValidatorLifecycleError::ValidatorAlreadyRegistered,
        0x97,
        StakingChain::Mainnet,
        0,
        0,
    );
}

#[test]
fn private_ip_exemption_skips_only_the_ip_error() {
    let mut state = registered_state();
    state.private_ip_exempt.insert(VALIDATOR);
    let mut profile = valid_profile();
    profile.node_ip = [127, 0, 0, 1];
    profile.name.clear();
    assert_rejected(
        &mut state,
        profile.clone(),
        ValidatorLifecycleError::NameLengthOutOfRange { len: 0 },
        0x130,
        StakingChain::Mainnet,
        0,
        0,
    );
    profile.name = "Private IP validator".into();
    assert_rejected(
        &mut state,
        profile,
        ValidatorLifecycleError::ValidatorAlreadyRegistered,
        0x97,
        StakingChain::Mainnet,
        0,
        0,
    );
}

#[test]
fn capacity_guard_stays_before_profile_and_duplicate_guards() {
    let mut state = registered_state();
    let mut invalid_profile = valid_profile();
    invalid_profile.name.clear();
    for index in 1..MAX_REGISTERED_VALIDATORS {
        if state.validators.len() == MAX_REGISTERED_VALIDATORS - 1 {
            assert_rejected(
                &mut state,
                invalid_profile.clone(),
                ValidatorLifecycleError::NameLengthOutOfRange { len: 0 },
                0x130,
                StakingChain::Mainnet,
                0,
                0,
            );
        }
        let index_bytes = (index as u16).to_be_bytes();
        let mut address = [0x55; 20];
        address[18..].copy_from_slice(&index_bytes);
        let mut profile = valid_profile();
        profile.node_ip = [8, 9, index_bytes[0], index_bytes[1]];
        profile.signer = address;
        state.validators.insert(
            address,
            RegisteredValidator {
                profile,
                registered_at: NOW,
                last_signer_or_ip_change: NOW,
                total_delegated: 0,
            },
        );
    }
    assert_eq!(state.validators.len(), MAX_REGISTERED_VALIDATORS);
    for profile in [invalid_profile, valid_profile()] {
        assert_rejected(
            &mut state,
            profile,
            ValidatorLifecycleError::TooManyValidators,
            0x96,
            StakingChain::Mainnet,
            0,
            0,
        );
    }
}

#[test]
fn front_end_guards_stay_before_profile_validation() {
    let mut state = registered_state();
    let mut profile = valid_profile();
    profile.name.clear();
    for (chain, initial_wei, available_balance, error, tag) in [
        (
            StakingChain::Local,
            0,
            0,
            ValidatorLifecycleError::ActionDisabledOnChain,
            0x92,
        ),
        (
            StakingChain::Mainnet,
            MAX_INITIAL_WEI + 1,
            u64::MAX,
            ValidatorLifecycleError::InvalidInputNumber,
            0x154,
        ),
        (
            StakingChain::Mainnet,
            10,
            9,
            ValidatorLifecycleError::InsufficientBalanceToDelegate,
            0x10b,
        ),
    ] {
        assert_rejected(
            &mut state,
            profile.clone(),
            error,
            tag,
            chain,
            initial_wei,
            available_balance,
        );
    }
}
