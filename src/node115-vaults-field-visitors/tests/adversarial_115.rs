#![forbid(unsafe_code)]

use node115_vaults_field_visitors::vault::{self, Field};

const ALL: [(&str, Field); 14] = [
    ("name", Field::Name),
    ("description", Field::Description),
    ("create_time", Field::CreateTime),
    ("vault_user", Field::VaultUser),
    ("pool_user", Field::VaultUser),
    ("leader", Field::Leader),
    ("user_states", Field::UserStates),
    ("leader_commission", Field::LeaderCommission),
    ("is_closed", Field::IsClosed),
    ("lockup_duration", Field::LockupDuration),
    ("allow_deposits", Field::AllowDeposits),
    ("relationship", Field::Relationship),
    ("always_close_on_withdraw", Field::AlwaysCloseOnWithdraw),
    ("s", Field::S),
];

#[test]
fn every_key_and_the_pool_user_alias_select_their_field_in_all_forms() {
    assert_eq!(vault::KEYS.len(), ALL.len());
    for (key, expected) in ALL {
        assert_eq!(vault::visit_str_rmp(key), Ok(expected));
        assert_eq!(vault::visit_str_json(key), Ok(expected));
        assert_eq!(vault::visit_bytes_rmp(key.as_bytes()), Ok(expected));
        assert_eq!(vault::visit_bytes_json(key.as_bytes()), Ok(expected));
    }
    assert_eq!(Field::S as u8, 12);
    assert_eq!(Field::Ignore as u8, 13);
}

#[test]
fn near_misses_are_ignored_not_rejected() {
    for bad in ["", "S", "ss", "Name", "vault_user ", "pool_users", "always_close_on_withdraws",
                "leader_commissio", "is_closed\0", "relation"] {
        assert_eq!(vault::visit_str_rmp(bad), Ok(Field::Ignore), "{bad:?}");
        assert_eq!(vault::visit_bytes_rmp(bad.as_bytes()), Ok(Field::Ignore), "{bad:?}");
    }
}

#[test]
fn key_from_bytes_rmp_keeps_the_out_slot_when_the_length_overruns() {
    let mut out = Ok(Field::Name);
    vault::key_from_bytes_rmp(b"leader", 7, &mut out);
    assert_eq!(out, Ok(Field::Name));
    vault::key_from_bytes_rmp(b"leaderXX", 6, &mut out);
    assert_eq!(out, Ok(Field::Leader));
}

#[test]
fn sub_account_tracker_raw_key_matcher_selects_both_maps_and_ignores_the_rest() {
    use node115_vaults_field_visitors::sub_account_tracker::{self as t, Field as F};
    assert_eq!(t::visit_bytes_rmp(b"user_to_sub_accounts"), Ok(F::UserToSubAccounts));
    assert_eq!(t::visit_bytes_rmp(b"sub_account_to_master"), Ok(F::SubAccountToMaster));
    for bad in [&b""[..], b"user_to_sub_account", b"sub_account_to_masters", b"master"] {
        assert_eq!(t::visit_bytes_rmp(bad), Ok(F::Ignore));
    }
    let mut out = Ok(F::Ignore);
    t::key_from_bytes_rmp(b"sub_account_to_master", 21, &mut out);
    assert_eq!(out, Ok(F::SubAccountToMaster));
    assert_eq!(F::Ignore as u8, 2);
}
