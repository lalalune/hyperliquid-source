use crate::oracle::Oracle;
use crate::qty::{Amount, Signed};
use crate::state::UserState;
use book::{summary, Requirement, Store, Summary};

impl UserState {
    /// Value above the requirement, of one isolated position or of the cross
    /// account.
    #[inline(never)]
    pub fn available(
        &self,
        asset: Option<u64>,
        requirement: Requirement,
        cap: u8,
        oracle: &Oracle,
        store: &Store,
    ) -> Signed {
        let (value, required) = match asset {
            None => {
                let totals = self.totals(false, requirement, cap, oracle, store);
                (totals.value, totals.required)
            }
            Some(asset) => {
                let Some(position) = self.position(asset).copied() else {
                    return Signed(0);
                };
                let mark = oracle.mark(asset);
                match summary(&position, mark, requirement, cap, store) {
                    Summary::Isolated(figures, _, required) => {
                        (Signed(figures.value), Amount(required))
                    }
                    _ => unreachable!(),
                }
            }
        };
        value - required.signed()
    }
}
