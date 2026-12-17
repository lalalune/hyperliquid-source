#![forbid(unsafe_code)]
//! Serde field-identifier visitors of the node #115 vault state records.
//!
//! Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
//! SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//!
//! Each module is the field-name matcher that the persisted-state decoder of one
//! vault record runs for every map key: a recognised name selects the field in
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
//! `research/work-items/RE-008-i3925-vaults-field-visitors`.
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
    /// `Vault`: 13 fields; `pool_user` is an alias of `vault_user` and `s` is field 12.
    vault [
        Name,
        Description,
        CreateTime,
        VaultUser,
        Leader,
        UserStates,
        LeaderCommission,
        IsClosed,
        LockupDuration,
        AllowDeposits,
        Relationship,
        AlwaysCloseOnWithdraw,
        S,
    ] {
        "name" / b"name" => Name,
        "description" / b"description" => Description,
        "create_time" / b"create_time" => CreateTime,
        "vault_user" / b"vault_user" => VaultUser,
        "pool_user" / b"pool_user" => VaultUser,
        "leader" / b"leader" => Leader,
        "user_states" / b"user_states" => UserStates,
        "leader_commission" / b"leader_commission" => LeaderCommission,
        "is_closed" / b"is_closed" => IsClosed,
        "lockup_duration" / b"lockup_duration" => LockupDuration,
        "allow_deposits" / b"allow_deposits" => AllowDeposits,
        "relationship" / b"relationship" => Relationship,
        "always_close_on_withdraw" / b"always_close_on_withdraw" => AlwaysCloseOnWithdraw,
        "s" / b"s" => S,
    }
}

field_visitor! {
    /// `SubAccountTracker`: `user_to_sub_accounts` (0), `sub_account_to_master` (1).
    sub_account_tracker [UserToSubAccounts, SubAccountToMaster] {
        "user_to_sub_accounts" / b"user_to_sub_accounts" => UserToSubAccounts,
        "sub_account_to_master" / b"sub_account_to_master" => SubAccountToMaster,
    }
}
