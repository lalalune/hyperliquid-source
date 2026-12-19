use crate::{vault::Ledger, User};
use std::panic::Location;

#[inline(never)]
pub fn negative_exempt(user: &User) -> bool {
    user == &PROTECTED_VAULT_SET_A[0]
        || user == &PROTECTED_VAULT_SET_A[1]
        || user == &PROTECTED_VAULT_SET_A[2]
        || user == &PROTECTED_VAULT_SET_A[3]
        || user == &PROTECTED_VAULT_SET_A[4]
        || user == &PROTECTED_VAULT_SET_A[5]
        || user == &PROTECTED_VAULT_SET_A[6]
        || user == &PROTECTED_VAULT_SET_A[7]
}
#[inline(never)]
pub fn share_exempt(user: &User) -> bool {
    user == &PROTECTED_VAULT_SET_B[0]
        || user == &PROTECTED_VAULT_SET_B[1]
        || user == &PROTECTED_VAULT_SET_B[2]
        || user == &PROTECTED_VAULT_SET_B[3]
        || user == &PROTECTED_VAULT_SET_B[4]
        || user == &PROTECTED_VAULT_SET_B[5]
        || user == &PROTECTED_VAULT_SET_B[6]
        || user == &PROTECTED_VAULT_SET_B[7]
}
#[inline(never)]
pub fn available(ledger: &Ledger, mut user: User) -> u64 {
    black_box(&mut user);
    ledger.available
}
#[inline(never)]
pub fn debit(ledger: &mut Ledger, mut user: User, units: u64) {
    black_box((ledger, &mut user, units));
}
#[inline(never)]
pub fn report(kind: u32, location: &'static Location<'static>) {
    black_box((kind, location));
    #[cfg(test)]
    crate::vectors::reported();
}
