// MIT. Offline adapter for the existing child, with no target code linked.
use node115_indexed_fee_credit::{IndexedLedger, TokenCredits, UserRow};
use std::mem::{offset_of, size_of};

fn volume(ledger: &IndexedLedger, user: &[u8; 20]) -> u64 {
    ledger.lookup(user).map_or(0, |row| {
        row.credits
            .iter()
            .fold(0u64, |sum, (_, cell)| sum.saturating_add(cell.extra))
    })
}

fn main() {
    assert_eq!(offset_of!(IndexedLedger, users), 0xb0);
    assert_eq!(offset_of!(UserRow, credits), 0xa0);
    assert_eq!(size_of::<(u64, TokenCredits)>(), 56);
    assert_eq!(size_of::<TokenCredits>(), 48);
    assert_eq!(offset_of!(TokenCredits, extra), 0);
    assert_eq!(offset_of!(TokenCredits, credited), 8);
    let user = [9; 20];
    let mut other = user;
    other[19] ^= 1;
    for count in [2u64, 64, 65, 129] {
        let mut ledger = IndexedLedger::default();
        for key in (0..count).rev() {
            ledger.credit_secondary(&user, key, u64::MAX);
        }
        let map = &ledger.lookup(&user).unwrap().credits;
        assert_eq!(map.is_large(), count > 64);
        assert_eq!(map.len(), count as usize);
        assert_eq!(volume(&ledger, &user), 0);
        ledger.credit_extra(&other, 0, u64::MAX);
        for key in 1..count {
            ledger.credit_extra(&user, key, 1);
        }
        ledger.credit_extra(&user, 0, 1_000_000 - count);
        assert_eq!(volume(&ledger, &user), 999_999);
        ledger.credit_extra(&user, 1, 1);
        assert_eq!(volume(&ledger, &user), 1_000_000);
        ledger.credit_extra(&user, 1, 2_498_999_999);
        assert_eq!(volume(&ledger, &user), 2_499_999_999);
        ledger.credit_extra(&user, 1, 1);
        assert_eq!(volume(&ledger, &user), 2_500_000_000);
        ledger.credit_extra(&user, count, u64::MAX);
        assert_eq!(volume(&ledger, &user), u64::MAX);
        println!("keys={count} before final insertion: secondary-only=0 extra=999999,1000000,2499999999,2500000000 sum overflow saturated");
    }
}
