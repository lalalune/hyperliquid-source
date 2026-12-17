use crate::oracle::Oracle;
use crate::qty::{Amount, Signed};
use book::{Position, Requirement, Store};
use rows::Positions;

#[repr(C)]
pub struct UserState {
    pub positions: Positions,
    pub words: [u64; 5],
    pub balance: Signed,
}

pub struct Totals {
    pub value: Signed,
    pub required: Amount,
    pub notional: Amount,
    pub balance: Signed,
}

pub struct Deficit {
    pub asset: Option<u64>,
    pub value: Signed,
    pub user: [u8; 20],
}

impl UserState {
    pub fn position(&self, asset: u64) -> Option<&Position> {
        self.positions.get(asset)
    }

    /// Cross value above the cross requirement.
    #[inline(always)]
    pub fn cross_available(
        &self,
        requirement: Requirement,
        cap: u8,
        oracle: &Oracle,
        store: &Store,
    ) -> Signed {
        let totals = self.totals(false, requirement, cap, oracle, store);
        totals.value - totals.required.signed()
    }
}
