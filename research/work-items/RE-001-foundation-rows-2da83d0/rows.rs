//! MIT. Callee-sensitive layout probe for the node 115 map constructor.
#![allow(dead_code)]
#[path = "l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
#[inline(never)]
pub fn keep() {
    std::hint::black_box(L1Map::<Key, ruint::aliases::U256>::from_unique_rows as *const ());
}

use ruint::aliases::U256;
#[cfg(native)]
type Key = U256;
#[cfg(not(native))]
#[derive(Eq, PartialEq)]
pub struct Key(U256);
#[cfg(not(native))]
impl Ord for Key {
    fn cmp(&self, rhs: &Self) -> std::cmp::Ordering {
        let (mut borrow, mut diff) = (0, 0);
        for (&a, &b) in self.0.as_limbs().iter().zip(rhs.0.as_limbs()) {
            let mut word = 0;
            borrow = std::arch::x86_64::_subborrow_u64(borrow, a, b, &mut word);
            diff |= word;
        }
        if diff == 0 {
            std::cmp::Ordering::Equal
        } else if borrow == 0 {
            std::cmp::Ordering::Greater
        } else {
            std::cmp::Ordering::Less
        }
    }
}
#[cfg(not(native))]
impl PartialOrd for Key {
    fn partial_cmp(&self, rhs: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(rhs))
    }
}
