//! Fee/volume credit into the per-user ledger rows (`0x3c1a3f0`, `0x3c1a250`).
use crate::ledger::{Address, FeeTracker};
use crate::qtys::{Ntl, Vlm};
use std::hint::black_box;

impl FeeTracker {
    #[inline(never)]
    pub(crate) fn credit_ntl_t3c1a3f0_a(&mut self, user: Address, key: u64, amount: Ntl) {
        let slot = self.rows.entry(user).or_default().by_key.entry(key).or_default();
        slot.ntl = slot.ntl + amount;
    }

    #[inline(never)]
    pub(crate) fn credit_vlm_t3c1a250_a(&mut self, user: Address, key: u64, amount: Vlm) {
        if amount.0 == 0 {
            return;
        }
        let slot = self.rows.entry(user).or_default().by_key.entry(key).or_default();
        slot.vlm = slot.vlm + amount;
        let total = self.user_vlm.entry(user).or_default().by_key.entry(key).or_default();
        *total = *total + amount;
    }
}

#[inline(never)]
pub fn anchor() {
    black_box(FeeTracker::credit_ntl_t3c1a3f0_a as fn(&mut FeeTracker, Address, u64, Ntl));
    black_box(FeeTracker::credit_vlm_t3c1a250_a as fn(&mut FeeTracker, Address, u64, Vlm));
}
