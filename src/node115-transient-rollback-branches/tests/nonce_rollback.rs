#[path = "../nonce.rs"]
mod nonce;

use node115_transient_rollback_branches::rehash::reserve::frame::{Account, AccountFault};
use nonce::{NonceAccount, revert_with_nonce};

#[test]
fn nonce_and_touch_share_the_resolved_account() {
    let mut accounts = [NonceAccount {
        account: Account {
            address: [9; 20],
            balance: [1; 4],
            flags: 255,
        },
        nonce: 0,
    }];
    let mut row = [9; 88];
    row[0] = 6;
    revert_with_nonce(&mut accounts, &row, false).unwrap();
    assert_eq!(accounts[0].nonce, 0);
    row[0] = 5;
    row[24..32].copy_from_slice(&u64::MAX.to_le_bytes());
    revert_with_nonce(&mut accounts, &row, false).unwrap();
    row[0] = 6;
    revert_with_nonce(&mut accounts, &row, false).unwrap();
    assert_eq!(accounts[0].nonce, u64::MAX - 1);
    row[0] = 7;
    row[21] = 1;
    row[20] ^= 1;
    assert!(matches!(
        revert_with_nonce(&mut accounts, &row, false),
        Err(AccountFault::Missing(_))
    ));
    assert_eq!(accounts[0].nonce, u64::MAX - 1);
    row[20] ^= 1;
    revert_with_nonce(&mut accounts, &row, false).unwrap();
    assert_eq!(accounts[0].nonce, 0);
    assert_eq!(accounts[0].account.flags, 0x7e);
    row[0] = 2;
    revert_with_nonce(&mut accounts, &row, false).unwrap();
    assert_eq!(accounts[0].account.flags, 0x7a);
}
