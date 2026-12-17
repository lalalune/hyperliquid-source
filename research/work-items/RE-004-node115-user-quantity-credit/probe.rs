//! Node #115 RE-004, outer credit operation, with explicit helper boundaries.
#[allow(dead_code)]
#[path = "../RE-008-node115-l1map-entry-layouts/l1map.rs"]
mod map;
use map::{Entry, L1Map};
use std::sync::LazyLock;
type User = [u8; 20];
type Totals = L1Map<u64, u64>;
#[repr(C)]
pub struct Ledger {
    other: [u64; 170],
    users: L1Map<User, Totals>,
    reserved: [u64; 8],
    limiter: [u64; 6],
    period: Option<std::num::NonZeroU64>,
    limit: u64,
}
// ABI controls. The verifier supplies the observed results at these call
// boundaries. No inference about initializer contents or alert effects.
pub mod sink {
    use std::hint::black_box;
    #[inline(never)]
    pub fn admit(
        state: &mut [u64; 6],
        now: &[u32; 3],
        period: std::num::NonZeroU64,
        limit: u64,
    ) -> bool {
        black_box((state, now, period, limit));
        black_box(limit != 0)
    }
    #[inline(never)]
    pub fn alert(kind: u32, location: &'static std::panic::Location<'static>) {
        black_box((kind, location));
    }
    #[inline(never)]
    pub fn init() -> Vec<u8> {
        black_box(vec![])
    }
}
static START: LazyLock<Vec<u8>> = LazyLock::new(sink::init);
#[inline(never)]
fn inner(m: &mut Totals, k: u64) -> Entry<'_, u64, u64> {
    m.entry(k)
}
#[inline(never)]
fn default(e: Entry<'_, u64, u64>) -> &mut u64 {
    e.or_default()
}
#[inline(never)]
fn outer(m: &mut L1Map<User, Totals>, k: User) -> Entry<'_, User, Totals> {
    m.entry(k)
}
#[inline(never)]
pub fn credit(l: &mut Ledger, user: User, k: u64, delta: u64, now: &[u32; 3]) -> bool {
    let totals = match outer(&mut l.users, user) {
        Entry::Occupied(o) => o.into_mut(),
        Entry::Vacant(v) => {
            if let Some(duration) = l.period {
                if !sink::admit(&mut l.limiter, now, duration, l.limit) {
                    return false;
                }
            }
            v.insert(Totals::default())
        }
    };
    LazyLock::force(&START);
    let amount = default(inner(totals, k));
    let old = *amount;
    *amount = match old.checked_add(delta) {
        Some(v) => v,
        None => {
            sink::alert(0, std::panic::Location::caller());
            old.saturating_add(delta)
        }
    };
    true
}

const _: () = {
    assert!(std::mem::offset_of!(Ledger, users) == 0x550);
    assert!(std::mem::offset_of!(Ledger, limiter) == 0x5b0);
    assert!(std::mem::offset_of!(Ledger, period) == 0x5e0);
    assert!(std::mem::offset_of!(Ledger, limit) == 0x5e8);
    assert!(std::mem::size_of::<(User, Totals)>() == 56);
    assert!(std::mem::size_of::<Entry<'_, User, Totals>>() == 64);
};

#[cfg(test)]
mod tests {
    use super::*;

    fn ledger() -> Ledger {
        Ledger {
            other: [0; 170],
            users: L1Map::default(),
            reserved: [0; 8],
            limiter: [0; 6],
            period: None,
            limit: 0,
        }
    }

    #[test]
    fn admission_only_on_miss() {
        let mut l = ledger();
        let now = [0; 3];
        assert!(credit(&mut l, [1; 20], 7, 5, &now));
        l.period = std::num::NonZeroU64::new(60_000);
        // The probe supplies false at the helper boundary for a zero limit.
        assert!(!credit(&mut l, [2; 20], 7, 5, &now));
        assert!(l.users.get(&[2; 20]).is_none());
        assert!(credit(&mut l, [1; 20], 7, 9, &now));
        assert_eq!(l.users.get(&[1; 20]).unwrap().get(&7), Some(&14));
        l.limit = 5;
        assert!(credit(&mut l, [2; 20], 7, 0, &now));
        assert_eq!(l.users.get(&[2; 20]).unwrap().get(&7), Some(&0));
    }

    #[test]
    fn two_promotions_and_saturation() {
        let mut l = ledger();
        let now = [0; 3];
        for i in (0..80).rev() {
            assert!(credit(&mut l, [i; 20], 0, 1, &now));
            assert!(credit(&mut l, [79; 20], i.into(), u64::MAX - 1, &now));
        }
        assert!(l.users.is_large());
        let totals = l.users.get(&[79; 20]).unwrap();
        assert!(totals.is_large());
        assert_eq!(totals.get(&0), Some(&u64::MAX));
        assert!(credit(&mut l, [79; 20], 1, 2, &now));
        assert_eq!(l.users.get(&[79; 20]).unwrap().get(&1), Some(&u64::MAX));
        assert_eq!(l.users.get(&[78; 20]).unwrap().get(&0), Some(&1));
    }
}
