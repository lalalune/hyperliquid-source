use crate::oracle::Oracle;
use crate::qty::{Amount, Signed};
use crate::state::{Totals, UserState};
use book::{summary, Position, Requirement, Store, Summary};

type Entry<'a> = (&'a u64, &'a Position);

/// A fold step that skips the entries it does not keep.
fn filtered<'a, T>(
    mut keep: impl FnMut(&Entry<'a>) -> bool,
    mut step: impl FnMut(T, Entry<'a>) -> T,
) -> impl FnMut(T, Entry<'a>) -> T {
    move |acc, entry| if keep(&entry) { step(acc, entry) } else { acc }
}

impl UserState {
    /// Sums the cross positions, or all of them, over the balance.
    #[inline(never)]
    pub fn totals(
        &self,
        all: bool,
        requirement: Requirement,
        cap: u8,
        oracle: &Oracle,
        store: &Store,
    ) -> Totals {
        let mut step = filtered(
            |(_, position)| all || { position.leverage }.is_cross(),
            |totals: Totals, (asset, position)| {
                let (figures, balance) =
                    match summary(&{ *position }, oracle.mark(*asset), requirement, cap, store) {
                        Summary::Cross(figures) => (figures, 0),
                        Summary::Isolated(figures, balance, _) => (figures, balance),
                    };
                Totals {
                    value: totals.value + Signed(figures.value),
                    required: totals.required + Amount(figures.required),
                    notional: totals.notional + Amount(figures.notional),
                    balance: totals.balance + Signed(balance),
                }
            },
        );
        let mut totals = Totals {
            value: self.balance,
            required: Amount(0),
            notional: Amount(0),
            balance: self.balance,
        };
        for entry in self.positions.iter() {
            totals = step(totals, entry);
        }
        totals
    }
}
