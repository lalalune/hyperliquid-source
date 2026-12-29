#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    Stakes,
    AllowedValidators,
    AllowAllValidators,
    Broadcasters,
    ValidatorToProfile,
    Delegations,
    Proposals,
    StakesDecayBucketGuard,
    JailedSigners,
    Jvt,
    JailUntil,
    SignerToLastManualUnjailTime,
    RetiredSigners,
    NativeTokenReserve,
    StageRewardBucketGuard,
    ValidatorToStagedRewards,
    DistributeRewardBucketGuard,
    UserStates,
    PendingWithdrawals,
    SelfDelegationRequirement,
    DisabledValidators,
    DisabledNodeIps,
    ValidatorToState,
    Lsc,
    Gms,
    Vms,
    Ignore,
}

// Only Parsed is observed. The opaque alternative models an indirect
// return without assigning a meaning to any bytes beyond the field.
#[repr(u8)]
pub enum FieldResult {
    Opaque([usize; 2]) = 0,
    Parsed(Field) = 9,
}

#[no_mangle]
pub fn target_fn(input: &[u8]) -> FieldResult {
    use FieldResult::Parsed;

    match input {
        b"stakes" => Parsed(Field::Stakes),
        b"allowed_validators" => Parsed(Field::AllowedValidators),
        b"allow_all_validators" => Parsed(Field::AllowAllValidators),
        b"broadcasters" => Parsed(Field::Broadcasters),
        b"validator_to_profile" => Parsed(Field::ValidatorToProfile),
        b"delegations" => Parsed(Field::Delegations),
        b"proposals" => Parsed(Field::Proposals),
        b"stakes_decay_bucket_guard" => Parsed(Field::StakesDecayBucketGuard),
        b"jailed_signers" => Parsed(Field::JailedSigners),
        b"jvt" => Parsed(Field::Jvt),
        b"jail_until" => Parsed(Field::JailUntil),
        b"signer_to_last_manual_unjail_time" => Parsed(Field::SignerToLastManualUnjailTime),
        b"retired_signers" => Parsed(Field::RetiredSigners),
        b"native_token_reserve" => Parsed(Field::NativeTokenReserve),
        b"stage_reward_bucket_guard" => Parsed(Field::StageRewardBucketGuard),
        b"validator_to_staged_rewards" => Parsed(Field::ValidatorToStagedRewards),
        b"distribute_reward_bucket_guard" => Parsed(Field::DistributeRewardBucketGuard),
        b"user_states" => Parsed(Field::UserStates),
        b"pending_withdrawals" => Parsed(Field::PendingWithdrawals),
        b"self_delegation_requirement" => Parsed(Field::SelfDelegationRequirement),
        b"disabled_validators" => Parsed(Field::DisabledValidators),
        b"disabled_node_ips" => Parsed(Field::DisabledNodeIps),
        b"validator_to_state" => Parsed(Field::ValidatorToState),
        b"lsc" => Parsed(Field::Lsc),
        b"gms" => Parsed(Field::Gms),
        b"vms" => Parsed(Field::Vms),
        _ => Parsed(Field::Ignore),
    }
}
