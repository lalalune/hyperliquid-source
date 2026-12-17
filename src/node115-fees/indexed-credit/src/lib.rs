#![forbid(unsafe_code)]
//! Node #115 user-map and token-map credit paths, 0x3c1a250 and 0x3c1a3f0.
//! These are projections of the accessed records, not a serialization format.
use indexmap::IndexMap;
use node115_assets::qtys::OverflowKind;
use node115_base::l1_map::{Entry, L1Map};
use node115_fees::{cached_state::CachedFeeState, UserAddress};

/// Six words, including the uninterpreted slot at +0x10.
#[derive(Default, Debug)]
#[repr(C)]
pub struct TokenCredits {
    pub extra: u64,
    pub credited: u64,
    reserved: u64,
    pub primary_paid: u64,
    pub net: u64,
    pub protocol: u64,
}

#[derive(Default)]
#[repr(C)]
pub struct UserRow {
    pub cached: Option<CachedFeeState>,
    before_credits: [u64; 4],
    pub credits: L1Map<u64, TokenCredits>,
    after_credits: [u64; 4],
}

#[derive(Default)]
#[repr(C)]
pub struct IndexedLedger {
    schedule: [u64; 22],
    pub users: IndexMap<UserAddress, UserRow>,
    before_secondary: [u64; 8],
    pub secondary: L1Map<UserAddress, L1Map<u64, u64>>,
}

// Preserve the three independently called entry operations.
#[inline(never)]
fn user_row(entry: indexmap::map::Entry<'_, UserAddress, UserRow>) -> &mut UserRow {
    entry.or_default()
}

#[inline(never)]
fn entry<K: Ord, V>(map: &mut L1Map<K, V>, key: K) -> Entry<'_, K, V> {
    map.entry(key)
}

#[inline(never)]
fn ensure<K: Ord, V: Default>(entry: Entry<'_, K, V>) -> &mut V {
    entry.or_default()
}

/// Report locally at the credit site. The target's diagnostic backend is separate.
#[cold]
#[inline(never)]
#[track_caller]
pub fn report_overflow(kind: OverflowKind) {
    use std::io::Write;
    let _ = writeln!(
        std::io::stderr(),
        "fee {kind:?} overflow at {}",
        std::panic::Location::caller()
    );
}

#[inline(always)]
#[track_caller]
fn add(dest: &mut u64, amount: u64) {
    let old = *dest;
    *dest = match old.checked_add(amount) {
        Some(sum) => sum,
        None => {
            report_overflow(OverflowKind::UnsignedAdd);
            old.saturating_add(amount)
        }
    };
}

impl IndexedLedger {
    /// Find a user without inserting on a miss.
    #[inline(never)]
    pub fn lookup(&self, user: &UserAddress) -> Option<&UserRow> {
        self.users.get(user)
    }

    /// Extra credit materializes a cell even when the amount is zero.
    #[inline(never)]
    pub fn credit_extra(&mut self, user: &UserAddress, token: u64, amount: u64) {
        let row = user_row(self.users.entry(*user));
        let cell = ensure(entry(&mut row.credits, token));
        add(&mut cell.extra, amount);
    }

    /// The two ledgers saturate independently, in this order.
    #[inline(never)]
    pub fn credit_secondary(&mut self, user: &UserAddress, token: u64, amount: u64) {
        if amount == 0 {
            return;
        }
        let row = user_row(self.users.entry(*user));
        let cell = ensure(entry(&mut row.credits, token));
        add(&mut cell.credited, amount);
        let tokens = ensure(entry(&mut self.secondary, *user));
        add(ensure(entry(tokens, token)), amount);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn accessed_offsets() {
        assert_eq!(offset_of!(IndexedLedger, users), 0xb0);
        assert_eq!(offset_of!(IndexedLedger, secondary), 0x138);
        assert_eq!(offset_of!(UserRow, credits), 0xa0);
        assert_eq!(size_of::<UserRow>(), 224);
        assert_eq!(size_of::<TokenCredits>(), 0x30);
        assert_eq!(offset_of!(TokenCredits, extra), 0);
        assert_eq!(offset_of!(TokenCredits, credited), 8);
    }

    #[test]
    fn zero_secondary_skips_both_maps_but_zero_extra_creates() {
        let mut ledger = IndexedLedger::default();
        let key = [7; 20];
        ledger.credit_secondary(&key, 8, 0);
        assert!(ledger.lookup(&key).is_none());
        assert!(ledger.secondary.is_empty());
        ledger.credit_extra(&key, 8, 0);
        let cell = ledger.lookup(&key).unwrap().credits.get(&8).unwrap();
        assert_eq!((cell.extra, cell.credited), (0, 0));
        assert!(ledger.secondary.is_empty());
    }

    #[test]
    fn independent_saturation_and_word_selection() {
        let mut ledger = IndexedLedger::default();
        let key = [1; 20];
        ledger.credit_extra(&key, 1, u64::MAX);
        ledger.credit_extra(&key, 1, 1);
        ledger.credit_secondary(&key, 1, 5);
        let cell = ledger.users[&key].credits.get(&1).unwrap();
        assert_eq!((cell.extra, cell.credited), (u64::MAX, 5));
        ledger
            .users
            .get_mut(&key)
            .unwrap()
            .credits
            .get_mut(&1)
            .unwrap()
            .credited = u64::MAX - 1;
        ledger.credit_secondary(&key, 1, 2);
        assert_eq!(ledger.secondary.get(&key).unwrap().get(&1), Some(&7));
        assert_eq!(
            ledger.users[&key].credits.get(&1).unwrap().credited,
            u64::MAX
        );
        ledger.credit_secondary(&key, 2, 1);
        *ledger.secondary.get_mut(&key).unwrap().get_mut(&2).unwrap() = u64::MAX;
        ledger.credit_secondary(&key, 2, 1);
        assert_eq!(ledger.secondary.get(&key).unwrap().get(&2), Some(&u64::MAX));
        assert_eq!(ledger.users[&key].credits.get(&2).unwrap().credited, 2);
    }

    #[test]
    fn address_tail_and_token_survive_map_growth() {
        let mut ledger = IndexedLedger::default();
        for n in 0..80 {
            let mut user = [0; 20];
            user[19] = n;
            ledger.credit_secondary(&user, u64::MAX, u64::from(n) + 1);
            ledger.credit_extra(&[0; 20], u64::from(n), u64::from(n));
        }
        for n in 0..80 {
            let mut user = [0; 20];
            user[19] = n;
            assert_eq!(
                ledger
                    .lookup(&user)
                    .unwrap()
                    .credits
                    .get(&u64::MAX)
                    .unwrap()
                    .credited,
                u64::from(n) + 1
            );
            assert_eq!(
                ledger.secondary.get(&user).unwrap().get(&u64::MAX),
                Some(&(u64::from(n) + 1))
            );
            assert_eq!(
                ledger.users[&[0; 20]]
                    .credits
                    .get(&u64::from(n))
                    .unwrap()
                    .extra,
                u64::from(n)
            );
        }
    }
}
