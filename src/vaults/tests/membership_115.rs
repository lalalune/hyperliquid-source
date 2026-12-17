//! Node #115 action 31, absent label. See RE-010-node115-sub-account-modify/membership-3925.
use vaults::sub_account::{check_sub_account_membership, ExistingSubAccount};

const MASTER: [u8; 20] = *b"0123456789abcdefghij";
const CHILD: [u8; 20] = *b"ABCDEFGHIJKLMNOPQRST";
// Both 0x366b201 and 0x366b248 write this prefix, including the last four bytes of each key.
const MISS: [u8; 42] = *b"\xeb\x000123456789abcdefghijABCDEFGHIJKLMNOPQRST";

fn row(address: [u8; 20]) -> ExistingSubAccount {
    ExistingSubAccount {
        address,
        label: String::new(),
    }
}

#[test]
fn missing_master_and_exhausted_rows_have_identical_ordered_payloads() {
    assert_eq!(
        vaults::TARGET_SHA256,
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    );
    let rows = [row(MASTER)];
    for children in [None, Some(&[][..]), Some(rows.as_slice())] {
        assert_eq!(
            check_sub_account_membership(MASTER, children, CHILD),
            Err(MISS)
        );
    }
}

#[test]
fn every_address_byte_matters_and_a_later_hit_skips_label_validation() {
    let mut rows = [row(CHILD), row(CHILD)];
    for i in 0..20 {
        rows[0].address = CHILD;
        rows[0].address[i] ^= 1;
        assert_eq!(
            check_sub_account_membership(MASTER, Some(&rows[..1]), CHILD),
            Err(MISS),
            "mismatch at byte {i}"
        );
        assert_eq!(
            check_sub_account_membership(MASTER, Some(&rows), CHILD),
            Ok(0x1a2)
        );
    }
}
