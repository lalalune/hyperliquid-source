#![forbid(unsafe_code)]
//! Serde field-identifier visitors of the node #115 staking state records.
//!
//! Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
//! SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//!
//! Each module is the field-name matcher that the persisted-state decoder of one
//! staking record runs for every map key: a recognised name selects the field in
//! declaration order, any other name is skipped (`Field::Ignore`), so unknown keys
//! are never an error. `*_str_*` is the text-key matcher and `*_bytes_*` the
//! raw-bytes matcher. The `_rmp` and `_json` variants differ only in the error type
//! of the surrounding decoder, which fixes the `Ok` tag byte of the returned
//! `Result` (9 and 0 in the target). The target holds each matcher in up to two
//! forms: an externally reachable one (`visit_*`) and one private to a single
//! decoder (`local_*`, reached through `key_from_*`). Which forms exist per record
//! is listed in the evidence packet; forms without a target instance are kept only
//! so every record exposes the same interface. Field names, order, aliases and the
//! ignore slot are read from the target's compare immediates and constant pools; see
//! `research/work-items/RE-008-node115-staking-state-field-visitors`.
//!
//! Build for comparison: `rustc +1.95.0 --edition=2021 --crate-type=rlib
//! -C opt-level=3 -C overflow-checks=yes --emit=obj src/lib.rs`.

/// Layout model of the MessagePack decoder error: nine variants, so `Result<Field, _>`
/// stores `Ok` as tag 9, as observed in the target.
#[derive(Debug, PartialEq, Eq)]
pub enum RmpErr {
    E0(u8, usize),
    E1(u8),
    E2(u8),
    E3(u8),
    E4(u8),
    E5(u8),
    E6(u8),
    E7(u8),
    E8(u8),
}

/// Layout model of the JSON decoder error: one boxed payload, so `Result<Field, _>`
/// stores `Ok` as tag 0, as observed in the target.
#[derive(Debug, PartialEq, Eq)]
pub struct JsonErr(pub Box<[usize; 2]>);

macro_rules! field_visitor {
    ($(#[$doc:meta])* $module:ident [$($variant:ident),+ $(,)?] { $($name:literal / $bytes:literal => $selected:ident,)+ }) => {
        $(#[$doc])*
        pub mod $module {
            use super::{JsonErr, RmpErr};

            /// Field selector in declaration order; `Ignore` is every unrecognised key.
            #[derive(Copy, Clone, Debug, PartialEq, Eq)]
            pub enum Field {
                $($variant,)+
                Ignore,
            }

            /// Every accepted key with the field it selects, in match order (an alias follows its field's wire name).
            pub const KEYS: &[(&str, Field)] = &[$(($name, Field::$selected),)+];

            /// Text-key matcher, externally reachable form, MessagePack error layout.
            #[inline(never)]
            pub fn visit_str_rmp(value: &str) -> Result<Field, RmpErr> {
                match value {
                    $($name => Ok(Field::$selected),)+
                    _ => Ok(Field::Ignore),
                }
            }

            /// Text-key matcher, externally reachable form, JSON error layout.
            #[inline(never)]
            pub fn visit_str_json(value: &str) -> Result<Field, JsonErr> {
                match value {
                    $($name => Ok(Field::$selected),)+
                    _ => Ok(Field::Ignore),
                }
            }

            /// Raw-bytes matcher, externally reachable form, MessagePack error layout.
            #[inline(never)]
            pub fn visit_bytes_rmp(value: &[u8]) -> Result<Field, RmpErr> {
                match value {
                    $($bytes => Ok(Field::$selected),)+
                    _ => Ok(Field::Ignore),
                }
            }

            /// Raw-bytes matcher, externally reachable form, JSON error layout.
            #[inline(never)]
            pub fn visit_bytes_json(value: &[u8]) -> Result<Field, JsonErr> {
                match value {
                    $($bytes => Ok(Field::$selected),)+
                    _ => Ok(Field::Ignore),
                }
            }

            #[inline(never)]
            fn local_str_rmp(value: &str) -> Result<Field, RmpErr> {
                match value {
                    $($name => Ok(Field::$selected),)+
                    _ => Ok(Field::Ignore),
                }
            }

            #[inline(never)]
            fn local_str_json(value: &str) -> Result<Field, JsonErr> {
                match value {
                    $($name => Ok(Field::$selected),)+
                    _ => Ok(Field::Ignore),
                }
            }

            #[inline(never)]
            fn local_bytes_rmp(value: &[u8]) -> Result<Field, RmpErr> {
                match value {
                    $($bytes => Ok(Field::$selected),)+
                    _ => Ok(Field::Ignore),
                }
            }

            /// Text-key entry of a decoder that keeps the matcher private to itself.
            pub fn key_from_str_rmp(value: &str, out: &mut Result<Field, RmpErr>) {
                *out = local_str_rmp(value);
            }

            /// As `key_from_str_rmp`, JSON error layout.
            pub fn key_from_str_json(value: &str, out: &mut Result<Field, JsonErr>) {
                *out = local_str_json(value);
            }

            /// Raw-bytes entry of a decoder that keeps the matcher private to itself. The key
            /// length arrives as the 32-bit MessagePack length prefix, so the private matcher
            /// only ever sees lengths below 2^32 (the target compares the length as 32 bits).
            pub fn key_from_bytes_rmp(buffer: &[u8], len: u32, out: &mut Result<Field, RmpErr>) {
                if let Some(value) = buffer.get(..len as usize) {
                    *out = local_bytes_rmp(value);
                }
            }
        }
    };
}

field_visitor! {
    /// `CStaking`: the consensus-staking state (26 keys).
    c_staking [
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
    ] {
        "stakes" / b"stakes" => Stakes,
        "allowed_validators" / b"allowed_validators" => AllowedValidators,
        "allow_all_validators" / b"allow_all_validators" => AllowAllValidators,
        "broadcasters" / b"broadcasters" => Broadcasters,
        "validator_to_profile" / b"validator_to_profile" => ValidatorToProfile,
        "delegations" / b"delegations" => Delegations,
        "proposals" / b"proposals" => Proposals,
        "stakes_decay_bucket_guard" / b"stakes_decay_bucket_guard" => StakesDecayBucketGuard,
        "jailed_signers" / b"jailed_signers" => JailedSigners,
        "jvt" / b"jvt" => Jvt,
        "jail_until" / b"jail_until" => JailUntil,
        "signer_to_last_manual_unjail_time" / b"signer_to_last_manual_unjail_time" => SignerToLastManualUnjailTime,
        "retired_signers" / b"retired_signers" => RetiredSigners,
        "native_token_reserve" / b"native_token_reserve" => NativeTokenReserve,
        "stage_reward_bucket_guard" / b"stage_reward_bucket_guard" => StageRewardBucketGuard,
        "validator_to_staged_rewards" / b"validator_to_staged_rewards" => ValidatorToStagedRewards,
        "distribute_reward_bucket_guard" / b"distribute_reward_bucket_guard" => DistributeRewardBucketGuard,
        "user_states" / b"user_states" => UserStates,
        "pending_withdrawals" / b"pending_withdrawals" => PendingWithdrawals,
        "self_delegation_requirement" / b"self_delegation_requirement" => SelfDelegationRequirement,
        "disabled_validators" / b"disabled_validators" => DisabledValidators,
        "disabled_node_ips" / b"disabled_node_ips" => DisabledNodeIps,
        "validator_to_state" / b"validator_to_state" => ValidatorToState,
        "lsc" / b"lsc" => Lsc,
        "gms" / b"gms" => Gms,
        "vms" / b"vms" => Vms,
    }
}

field_visitor! {
    /// `Staking` (`l1/src/staking.rs`): the epoch-indexed validator-set state.
    staking [
        EpochStates,
        ActiveEpoch,
        CurEpochState,
        CurEpoch,
        EpochDurationSeconds,
        AllowedValidators,
    ] {
        "epoch_states" / b"epoch_states" => EpochStates,
        "active_epoch" / b"active_epoch" => ActiveEpoch,
        "cur_epoch_state" / b"cur_epoch_state" => CurEpochState,
        "cur_epoch" / b"cur_epoch" => CurEpoch,
        "epoch_duration_seconds" / b"epoch_duration_seconds" => EpochDurationSeconds,
        "allowed_validators" / b"allowed_validators" => AllowedValidators,
    }
}

field_visitor! {
    /// `Proposal`: one governance proposal held in `CStaking::proposals`.
    proposal [Title, Description, End, Votes, Proposer, Quorum, Category] {
        "title" / b"title" => Title,
        "description" / b"description" => Description,
        "end" / b"end" => End,
        "votes" / b"votes" => Votes,
        "proposer" / b"proposer" => Proposer,
        "quorum" / b"quorum" => Quorum,
        "category" / b"category" => Category,
    }
}

field_visitor! {
    /// `CValidatorProfile`: the stored validator profile (`CStaking::validator_to_profile`).
    c_validator_profile [NodeIp, Name, Description, DelegationsDisabled, CommissionBps, Signer] {
        "node_ip" / b"node_ip" => NodeIp,
        "name" / b"name" => Name,
        "description" / b"description" => Description,
        "delegations_disabled" / b"delegations_disabled" => DelegationsDisabled,
        "commission_bps" / b"commission_bps" => CommissionBps,
        "signer" / b"signer" => Signer,
    }
}

field_visitor! {
    /// `EpochTracker`: the rolling per-epoch value window.
    epoch_tracker [EpochValues, Current, Period, NKeep, CurrentRound] {
        "epoch_values" / b"epoch_values" => EpochValues,
        "current" / b"current" => Current,
        "period" / b"period" => Period,
        "n_keep" / b"n_keep" => NKeep,
        "current_round" / b"current_round" => CurrentRound,
    }
}

field_visitor! {
    /// `CValidatorState`: per-validator lifecycle timestamps (`CStaking::validator_to_state`).
    c_validator_state [RegisterTime, LastSignerChangeTime, DelegationsBlocked] {
        "register_time" / b"register_time" => RegisterTime,
        "last_signer_change_time" / b"last_signer_change_time" => LastSignerChangeTime,
        "delegations_blocked" / b"delegations_blocked" => DelegationsBlocked,
    }
}

field_visitor! {
    /// `EpochState`: the validator states of one `Staking` epoch.
    epoch_state [ValidatorStates, StartTime] {
        "validator_states" / b"validator_states" => ValidatorStates,
        "start_time" / b"start_time" => StartTime,
    }
}

field_visitor! {
    /// `ValidatorState` (two-field record): delegated total and per-delegator epoch delegations.
    validator_delegation_state [TotalDelegated, DelegatorToEpochDelegation] {
        "total_delegated" / b"total_delegated" => TotalDelegated,
        "delegator_to_epoch_delegation" / b"delegator_to_epoch_delegation" => DelegatorToEpochDelegation,
    }
}

field_visitor! {
    /// `ValidatorState` (three-field record): delegations with the hot and cold user.
    validator_user_state [Delegations, HotUser, ColdUser] {
        "delegations" / b"delegations" => Delegations,
        "hot_user" / b"hot_user" => HotUser,
        "cold_user" / b"cold_user" => ColdUser,
    }
}

field_visitor! {
    /// `EpochDelegation`: short wire keys with their long aliases.
    epoch_delegation [Current, LazyMin, LazyEpochRound] {
        "c" / b"c" => Current,
        "current" / b"current" => Current,
        "m" / b"m" => LazyMin,
        "lazy_min" / b"lazy_min" => LazyMin,
        "e" / b"e" => LazyEpochRound,
        "lazy_epoch_round" / b"lazy_epoch_round" => LazyEpochRound,
    }
}

field_visitor! {
    /// `CValidatorStakes`: the bounded validator stake table (`CStaking::stakes`).
    c_validator_stakes [MaxNValidators, ValidatorToStake, Hv] {
        "max_n_validators" / b"max_n_validators" => MaxNValidators,
        "validator_to_stake" / b"validator_to_stake" => ValidatorToStake,
        "hv" / b"hv" => Hv,
    }
}

field_visitor! {
    /// `PendingWithdrawals`: the staking withdrawal queue (`CStaking::pending_withdrawals`).
    pending_withdrawals [Queue, UserToTotalWithdrawal] {
        "queue" / b"queue" => Queue,
        "user_to_total_withdrawal" / b"user_to_total_withdrawal" => UserToTotalWithdrawal,
    }
}

field_visitor! {
    /// `RetiredSigner`: a signer retired at an epoch round (`CStaking::retired_signers`).
    retired_signer [Validator, LastEpochRound] {
        "validator" / b"validator" => Validator,
        "last_epoch_round" / b"last_epoch_round" => LastEpochRound,
    }
}

field_visitor! {
    /// `Delegations`: delegation ledgers by user and by validator (`CStaking::delegations`).
    delegations [UserToDelegations, ValidatorToState] {
        "user_to_delegations" / b"user_to_delegations" => UserToDelegations,
        "validator_to_state" / b"validator_to_state" => ValidatorToState,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! check_module {
        ($module:ident, $fields:expr) => {{
            let mut seen = 0usize;
            for (name, field) in $module::KEYS {
                let index = *field as usize;
                assert!(index == seen || index + 1 == seen, "{name}");
                seen = index + 1;
                assert_eq!($module::visit_str_rmp(name).unwrap(), *field);
                assert_eq!($module::visit_str_json(name).unwrap(), *field);
                assert_eq!($module::visit_bytes_rmp(name.as_bytes()).unwrap(), *field);
                assert_eq!($module::visit_bytes_json(name.as_bytes()).unwrap(), *field);
                let mut out = Ok($module::Field::Ignore);
                $module::key_from_str_rmp(name, &mut out);
                assert_eq!(out.unwrap(), *field);
                let mut out = Ok($module::Field::Ignore);
                $module::key_from_str_json(name, &mut out);
                assert_eq!(out.unwrap(), *field);
                let mut out = Ok($module::Field::Ignore);
                $module::key_from_bytes_rmp(name.as_bytes(), name.len() as u32, &mut out);
                assert_eq!(out.unwrap(), *field);
                // A key extended or cut by one byte is not the same field.
                let longer = format!("{name}_");
                assert_eq!(
                    $module::visit_str_rmp(&longer).unwrap(),
                    $module::Field::Ignore
                );
                let shorter = &name[..name.len() - 1];
                if !$module::KEYS.iter().any(|(key, _)| *key == shorter) {
                    assert_eq!(
                        $module::visit_bytes_rmp(shorter.as_bytes()).unwrap(),
                        $module::Field::Ignore
                    );
                }
            }
            assert_eq!(seen, $fields);
            assert_eq!($module::Field::Ignore as usize, $fields);
            assert_eq!($module::visit_str_json("").unwrap(), $module::Field::Ignore);
            assert_eq!(
                $module::visit_bytes_rmp(&[0xff]).unwrap(),
                $module::Field::Ignore
            );
            // A length prefix beyond the buffer selects nothing and leaves the slot untouched.
            let mut out = Ok($module::Field::Ignore);
            $module::key_from_bytes_rmp(b"x", 2, &mut out);
            assert_eq!(out.unwrap(), $module::Field::Ignore);
        }};
    }

    #[test]
    fn every_key_selects_its_declaration_index() {
        check_module!(c_staking, 26);
        check_module!(staking, 6);
        check_module!(proposal, 7);
        check_module!(c_validator_profile, 6);
        check_module!(epoch_tracker, 5);
        check_module!(c_validator_state, 3);
        check_module!(epoch_state, 2);
        check_module!(validator_delegation_state, 2);
        check_module!(validator_user_state, 3);
        check_module!(epoch_delegation, 3);
        check_module!(c_validator_stakes, 3);
        check_module!(pending_withdrawals, 2);
        check_module!(retired_signer, 2);
        check_module!(delegations, 2);
    }

    #[test]
    fn results_are_two_words_returned_through_memory() {
        assert_eq!(core::mem::size_of::<Result<c_staking::Field, RmpErr>>(), 16);
        assert_eq!(
            core::mem::size_of::<Result<c_staking::Field, JsonErr>>(),
            16
        );
    }
}
