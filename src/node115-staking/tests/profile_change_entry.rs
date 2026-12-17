//! Check order of the change arm in the action entry `0x2c77640`.
use node115_staking::{
    Address, JailingTime, StakingChain, TAG_ACTION_DISABLED_ON_CHAIN, TAG_INVALID_INPUT,
    TAG_INVALID_INPUT_NUMBER, TAG_INVALID_VALIDATOR, TAG_UNKNOWN_VALIDATOR,
    ValidatorLifecycleState, ValidatorProfileInput, ValidatorProfilePatch,
};

const NOW: JailingTime = JailingTime::new(719_164, 100, 0);
const TOO_LARGE: Option<u64> = Some(u64::MAX);

fn address(byte: u8) -> Address {
    [byte; 20]
}

/// Validators 1 and 2 are protected and signer 12 is jailed, so validator 1
/// may not change its signer.
fn state() -> ValidatorLifecycleState {
    let mut state = ValidatorLifecycleState {
        permissionless: true,
        ..Default::default()
    };
    for id in 1..=2 {
        let profile = ValidatorProfileInput {
            node_ip: [8, 8, 8, id],
            signer: address(10 + id),
            name: format!("Validator {id}"),
            description: "Synthetic validator".into(),
            commission_bps: 100,
            disable_delegations: false,
        };
        state
            .register_validator(StakingChain::Mainnet, NOW, address(id), profile, 0, 0)
            .unwrap();
    }
    state.protected_validators.extend([address(1), address(2)]);
    state.jailed_signers.insert(address(12));
    state
}

fn submit(
    state: &mut ValidatorLifecycleState,
    chain: StakingChain,
    user: u8,
    patch: ValidatorProfilePatch,
) -> Result<(), u16> {
    state
        .submit_profile_change(chain, NOW, address(user), patch, true, None)
        .map_err(|error| error.native_tag())
}

#[test]
fn signer_and_chain_checks_precede_the_lifecycle_checks() {
    let mut s = state();
    let before = s.clone();
    let patch = |signer: Option<u8>, ip: bool| ValidatorProfilePatch {
        signer: signer.map(address),
        node_ip: ip.then_some([9, 9, 9, 9]),
        commission_bps: TOO_LARGE,
        ..Default::default()
    };
    let local = StakingChain::Local;
    // Every patch also breaks the commission limit, which is checked last.
    assert_eq!(
        submit(&mut s, local, 1, patch(Some(20), true)),
        Err(TAG_INVALID_INPUT)
    );
    assert_eq!(
        submit(&mut s, local, 1, patch(Some(11), true)),
        Err(TAG_ACTION_DISABLED_ON_CHAIN)
    );
    assert_eq!(
        submit(&mut s, local, 1, patch(Some(11), false)),
        Err(TAG_INVALID_INPUT_NUMBER)
    );
    assert_eq!(
        submit(&mut s, StakingChain::Mainnet, 1, patch(Some(11), true)),
        Err(TAG_INVALID_INPUT_NUMBER)
    );
    // An unknown user is noticed here only when a signer is supplied.
    assert_eq!(
        submit(&mut s, local, 9, patch(Some(20), true)),
        Err(TAG_UNKNOWN_VALIDATOR)
    );
    assert_eq!(
        submit(&mut s, local, 9, patch(None, true)),
        Err(TAG_ACTION_DISABLED_ON_CHAIN)
    );
    s.permissionless = false;
    assert_eq!(
        submit(&mut s, local, 1, patch(Some(20), true)),
        Err(TAG_INVALID_VALIDATOR)
    );
    s.permissionless = true;
    assert_eq!(s, before);
}

#[test]
fn an_accepted_change_reaches_the_profile() {
    let mut s = state();
    s.jailed_signers.clear();
    let patch = ValidatorProfilePatch {
        signer: Some(address(20)),
        ..Default::default()
    };
    submit(&mut s, StakingChain::Local, 1, patch).unwrap();
    assert_eq!(s.validators[&address(1)].profile.signer, address(20));
}
