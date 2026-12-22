// SPDX-License-Identifier: MIT
type User = [u8; 20];
#[derive(Debug, PartialEq, Eq)]
pub struct Withdrawal {
    amount: u64,
    user: User,
}
#[repr(C)]
pub struct Account {
    balance: u64,
    other: [u64; 2],
}

#[inline(never)]
fn paid<I: Iterator<Item = Withdrawal>>(it: I) -> Vec<Withdrawal> {
    it.collect()
}
#[unsafe(no_mangle)]
pub fn settle(rows: Vec<Withdrawal>, accounts: &mut L1Map<User, Account>) -> Vec<Withdrawal> {
    paid(rows.into_iter().filter_map(|row| {
        let account = accounts.get_mut(&row.user)?;
        account.balance = account.balance.checked_sub(row.amount)?;
        Some(row)
    }))
}
