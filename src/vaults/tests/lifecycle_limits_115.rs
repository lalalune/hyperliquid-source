//! RE-010 #3925 — Linux x86-64 node #115, ELF virtual addresses.
//! See RE-010-node115-vault-withdrawal/lifecycle-limits for the branch evidence.

use vaults::lifecycle::{max_withdrawable_for_user, validate_new_vault, NewVaultError};

#[test]
fn deposit_bounds_precede_invalid_name_and_description() {
    // 0x44ae355..0x44ae37c uses unsigned comparisons and preserves the
    // rejected upper amount. Only the admitted interval reaches 0x44ae3bc.
    const FIRST_INVALID: u64 = 0x0ccc_cccc_cccc_cccc;
    let invalid_metadata = |amount| validate_new_vault(amount, "", "", 3, false).unwrap_err();
    assert_eq!(
        invalid_metadata(99_999_999),
        NewVaultError::InitialDepositTooSmall
    );
    for amount in [FIRST_INVALID, u64::MAX] {
        assert_eq!(
            invalid_metadata(amount),
            NewVaultError::InvalidUsdAmount { amount }
        );
    }

    for amount in [100_000_000, FIRST_INVALID - 1] {
        assert_eq!(invalid_metadata(amount), NewVaultError::NameTooShort);
        let config = validate_new_vault(amount, "abc", "0123456789", 3, false).unwrap();
        assert_eq!(config.initial_usd, amount);
    }
}

#[test]
fn leader_reserve_increases_on_the_first_truncated_unit_above_the_floor() {
    // 0x44ac3ed truncates the user's half before 0x44ac44c subtracts it.
    // The odd unit therefore goes to followers. At 1_900_000_019 their
    // scaled amount first truncates to 100_000_001 (0x44ac4a4..0x44ac4cb).
    for (total, share, leader_cap) in [
        (3_800_000_036, 1_900_000_018, 1_800_000_018),
        (3_800_000_037, 1_900_000_018, 1_800_000_017),
        (3_800_000_038, 1_900_000_019, 1_800_000_018),
    ] {
        assert_eq!(
            max_withdrawable_for_user(total, 0.5, false),
            share,
            "total={total}"
        );
        assert_eq!(
            max_withdrawable_for_user(total, 0.5, true),
            leader_cap,
            "total={total}"
        );
    }
}
