//! Node #115 boundary and adversarial tests for `vaults` (Issue #3925).
#![forbid(unsafe_code)]

use vaults::amount::{AmountOverflow, vault_amount};
use vaults::lifecycle::{
    DEFAULT_LEADER_COMMISSION, LEADER_MIN_REMAINING_USD, LOCKUP_SECONDS_MAINNET,
    LOCKUP_SECONDS_NON_MAINNET, MAX_INITIAL_USD, MIN_INITIAL_USD, NewVaultError,
    TAG_ERR_DESC_TOO_SHORT, TAG_ERR_INITIAL_DEPOSIT_TOO_SMALL, TAG_ERR_INVALID_USD_AMOUNT,
    TAG_ERR_NAME_TOO_LONG, TAG_ERR_NAME_TOO_SHORT, TAG_ERR_STRING_TOO_LONG,
    aggregate_vault_equity, max_withdrawable_for_user, validate_new_vault,
};
use vaults::sub_account::{
    BASE_SUB_ACCOUNT_CAP, ExistingSubAccount, MAX_EXTRA_SUB_ACCOUNTS, MIN_VOLUME_RAW,
    SubAccountReject, TAG_ERR_DUPLICATE_ADDRESS, TAG_ERR_DUPLICATE_LABEL,
    TAG_ERR_INVALID_LABEL_LEN, TAG_ERR_LIMIT_REACHED, TAG_ERR_NAME_TOO_LONG as TAG_SUB_NAME_TOO_LONG,
    TAG_ERR_SUB_ACCOUNT_NOT_FOUND, TAG_ERR_VOLUME_TOO_LOW, TAG_SUCCESS,
    VOLUME_PER_EXTRA_SUB_ACCOUNT, admit_sub_account, max_sub_accounts_for_volume,
    modify_sub_account, validate_sub_account_label,
};
use vaults::{NEG_TINY_EPS, TINY_EPS, checked_ratio, finite_clamp_i64};

const fn addr(b: u8) -> [u8; 20] {
    [b; 20]
}

#[test]
fn checked_ratio_exact_node115_epsilon_and_nonfinite_boundaries() {
    // Exact -1e-15 is rejected (<= -1e-15).
    assert_eq!(checked_ratio(NEG_TINY_EPS, 1.0), None);
    // Strict interior (-1e-15, 0.0) clamps to +0.0.
    let just_above_neg_eps = f64::from_bits(NEG_TINY_EPS.to_bits() - 1);
    assert!(just_above_neg_eps > NEG_TINY_EPS && just_above_neg_eps < 0.0);
    assert_eq!(checked_ratio(just_above_neg_eps, TINY_EPS), Some(0.0));

    // Denominator strictly below 1e-15 rejected even when numerator clamped to 0.
    let just_below_eps = f64::from_bits(TINY_EPS.to_bits() - 1);
    assert_eq!(checked_ratio(just_above_neg_eps, just_below_eps), None);
    assert_eq!(checked_ratio(0.0, just_below_eps), None);
    assert_eq!(checked_ratio(0.0, TINY_EPS), Some(0.0));

    // Non-finite inputs and overflowing quotients return None.
    assert_eq!(checked_ratio(f64::NAN, 1.0), None);
    assert_eq!(checked_ratio(1.0, f64::NAN), None);
    assert_eq!(checked_ratio(f64::INFINITY, 1.0), None);
    assert_eq!(checked_ratio(f64::MAX, TINY_EPS), None);
    assert_eq!(finite_clamp_i64(f64::INFINITY), 0);
    assert_eq!(finite_clamp_i64(f64::NEG_INFINITY), 0);
    assert_eq!(finite_clamp_i64(f64::NAN), 0);
}

#[test]
fn vault_amount_extra_flag_and_dual_overflow_recording() {
    // extra_flag bit 0 set suppresses extra_value even when present_in_third == true.
    let suppressed = vault_amount(Some(10), 0, 500, true, 0x01, 10_000);
    assert_eq!(suppressed.value, 15);
    assert!(suppressed.overflows.is_empty());

    // extra_flag bit 0 clear (e.g. 0x02) includes extra_value.
    let included = vault_amount(None, -5, 500, true, 0x02, 10_000);
    assert_eq!(included.value, -5 + (10_500 / 100));
    assert!(included.overflows.is_empty());

    // Simultaneous u64 sum overflow + i64 total overflow records both in order.
    let both = vault_amount(Some(i64::MAX - 10), 0, u64::MAX, true, 0, 1);
    assert_eq!(both.value, i64::MAX);
    assert_eq!(both.overflows, vec![AmountOverflow::Sum, AmountOverflow::Total]);
}

#[test]
fn aggregate_vault_equity_tag_2_only_and_leader_reserve_cap() {
    let children = [addr(2), addr(3)];
    let (no_children, ovf0) = aggregate_vault_equity(addr(1), 1, &children, |a| match a[0] {
        1 => 500,
        _ => 1_000,
    });
    assert_eq!((no_children, ovf0), (500, 0));

    let (with_children, ovf2) = aggregate_vault_equity(addr(1), 2, &children, |a| match a[0] {
        1 => i64::MAX - 10,
        2 => 100,
        _ => 50,
    });
    assert_eq!((with_children, ovf2), (i64::MAX, 2));

    // Follower withdraws full equity; leader keeps at least $100 (100_000_000) or 0.05/0.95 of followers.
    assert_eq!(max_withdrawable_for_user(1_000_000_000, 0.2, false), 200_000_000);
    assert_eq!(
        max_withdrawable_for_user(1_000_000_000, 0.2, true),
        200_000_000 - LEADER_MIN_REMAINING_USD as u64
    );
    // Large follower pool makes 0.05/0.95 ratio dominate the $100 floor.
    let total = 100_000_000_000i64; // $100,000
    let leader_cap = max_withdrawable_for_user(total, 0.1, true); // $10k leader, $90k followers -> keep ~$4,736.84
    assert!(leader_cap < 10_000_000_000 - LEADER_MIN_REMAINING_USD as u64);
    assert!(leader_cap > 5_000_000_000);
}

#[test]
fn validate_new_vault_exact_error_tags_and_mainnet_lockup() {
    let ok_desc = "0123456789";
    assert_eq!(
        validate_new_vault(MAX_INITIAL_USD, "abc", ok_desc, 3, false).unwrap_err().tag(),
        TAG_ERR_INVALID_USD_AMOUNT
    );
    assert_eq!(
        validate_new_vault(MIN_INITIAL_USD - 1, "abc", ok_desc, 3, false).unwrap_err().tag(),
        TAG_ERR_INITIAL_DEPOSIT_TOO_SMALL
    );
    assert_eq!(
        validate_new_vault(MIN_INITIAL_USD, &"a".repeat(101), ok_desc, 3, false).unwrap_err().tag(),
        TAG_ERR_STRING_TOO_LONG
    );
    assert_eq!(
        validate_new_vault(MIN_INITIAL_USD, "ab", ok_desc, 3, false).unwrap_err().tag(),
        TAG_ERR_NAME_TOO_SHORT
    );
    assert_eq!(
        validate_new_vault(MIN_INITIAL_USD, &"a".repeat(51), ok_desc, 3, false).unwrap_err().tag(),
        TAG_ERR_NAME_TOO_LONG
    );
    assert_eq!(
        validate_new_vault(MIN_INITIAL_USD, "abc", "short", 3, false).unwrap_err().tag(),
        TAG_ERR_DESC_TOO_SHORT
    );
    assert_eq!(
        validate_new_vault(MIN_INITIAL_USD, "abc", &"d".repeat(251), 3, false),
        Err(NewVaultError::DescriptionOuterTooLong { len: 251 })
    );

    let mainnet = validate_new_vault(MIN_INITIAL_USD, "abc", ok_desc, 3, false).unwrap();
    assert_eq!(mainnet.lockup_seconds, LOCKUP_SECONDS_MAINNET);
    assert_eq!(mainnet.leader_commission, DEFAULT_LEADER_COMMISSION);

    let testnet = validate_new_vault(MIN_INITIAL_USD, "abc", ok_desc, 0, true).unwrap();
    assert_eq!(testnet.lockup_seconds, LOCKUP_SECONDS_NON_MAINNET);
    assert_eq!(testnet.leader_commission, 0.0);
}

#[test]
fn sub_account_cap_case_insensitive_dedup_and_modify() {
    assert_eq!(max_sub_accounts_for_volume(0), BASE_SUB_ACCOUNT_CAP);
    assert_eq!(
        max_sub_accounts_for_volume(u64::MAX),
        BASE_SUB_ACCOUNT_CAP + MAX_EXTRA_SUB_ACCOUNTS
    );
    assert_eq!(
        max_sub_accounts_for_volume(VOLUME_PER_EXTRA_SUB_ACCOUNT * 3),
        BASE_SUB_ACCOUNT_CAP + 3
    );

    // Label byte-length bounds 1..=16.
    assert_eq!(validate_sub_account_label("", &[]).unwrap_err().tag(), TAG_ERR_INVALID_LABEL_LEN);
    assert_eq!(
        validate_sub_account_label(&"x".repeat(17), &[]).unwrap_err().tag(),
        TAG_ERR_INVALID_LABEL_LEN
    );
    assert_eq!(
        validate_sub_account_label("Alpha", &["aLpHa"]).unwrap_err().tag(),
        TAG_ERR_DUPLICATE_LABEL
    );

    // Admission checks order: volume -> limit -> duplicate addr -> outer len -> inner label.
    assert_eq!(
        admit_sub_account(MIN_VOLUME_RAW - 1, addr(1), "ok", &[], false).unwrap_err().tag(),
        TAG_ERR_VOLUME_TOO_LOW
    );
    let mut existing: Vec<ExistingSubAccount> = (0..BASE_SUB_ACCOUNT_CAP as u8)
        .map(|i| ExistingSubAccount { address: addr(i + 1), label: format!("sub{i}") })
        .collect();
    assert_eq!(
        admit_sub_account(MIN_VOLUME_RAW, addr(99), "new", &existing, false).unwrap_err().tag(),
        TAG_ERR_LIMIT_REACHED
    );
    assert_eq!(
        admit_sub_account(MIN_VOLUME_RAW, addr(1), "new", &existing[..1], true).unwrap_err().tag(),
        TAG_ERR_DUPLICATE_ADDRESS
    );
    assert_eq!(
        admit_sub_account(MIN_VOLUME_RAW, addr(99), &"z".repeat(101), &[], false)
            .unwrap_err()
            .tag(),
        TAG_SUB_NAME_TOO_LONG
    );

    // Modify: not found -> 0xeb, duplicate case-insensitive -> 0xe6, valid -> TAG_SUCCESS.
    assert_eq!(
        modify_sub_account(&mut existing, addr(200), "fresh").unwrap_err().tag(),
        TAG_ERR_SUB_ACCOUNT_NOT_FOUND
    );
    assert_eq!(
        modify_sub_account(&mut existing, addr(1), "SUB1"),
        Err(SubAccountReject::DuplicateLabel)
    );
    assert_eq!(modify_sub_account(&mut existing, addr(1), "Renamed"), Ok(TAG_SUCCESS));
    assert_eq!(existing[0].label, "Renamed");
}

/// `0x366b0d0` calls the guard at `0x366b1e7` without the renamed address, and
/// the loop at `0x366b40d..0x366b446` compares every row of the master. #115
/// therefore rejects an account's own label, including a case-only change.
#[test]
fn modify_sub_account_rejects_its_own_label() {
    let mut existing = vec![
        ExistingSubAccount { address: addr(1), label: "Alpha".to_string() },
        ExistingSubAccount { address: addr(2), label: "beta".to_string() },
    ];
    let before = existing.clone();
    for label in ["Alpha", "ALPHA", "Beta"] {
        let err = modify_sub_account(&mut existing, addr(1), label).unwrap_err();
        assert_eq!(err.tag(), 0xe6);
        assert_eq!(existing, before);
    }
    // The label guard runs before the row search, so an unknown address
    // with a taken label is also a duplicate.
    assert_eq!(
        modify_sub_account(&mut existing, addr(9), "alpha"),
        Err(SubAccountReject::DuplicateLabel)
    );
    assert_eq!(
        modify_sub_account(&mut existing, addr(9), "gamma"),
        Err(SubAccountReject::SubAccountNotFound)
    );
}
