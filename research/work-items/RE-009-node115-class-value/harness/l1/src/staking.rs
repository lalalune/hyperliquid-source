//! Value of the staked balance of an account.
use crate::{qtys::Signed, spot::User, valuation::Exchange};

pub struct Free([u64; 4]);

unsafe extern "Rust" {
    fn free_balance(free: &Free, user: User, all: bool) -> Option<u64>;
}

impl Exchange {
    #[inline]
    pub(crate) fn staked_value(&self, user: &User) -> Signed {
        let Some(token) = self.spot.staked else { return Signed(0) };
        let amount = unsafe { free_balance(&self.free, *user, true) }.unwrap_or(0);
        self.spot.value(token, amount, &self.books).signed()
    }
}
