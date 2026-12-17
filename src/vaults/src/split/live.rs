//! Split using a single mutable base map across all reads and writes.
use super::availability::{Availability, Diagnostic, Stop};
use super::*;
use crate::weight_update::{BaseLedger, LedgerInputs, OverflowSite, WeightOverflow};

#[derive(Debug, PartialEq, Eq)]
pub enum LiveStop {
    Amount(SplitStop),
    Availability(Stop),
}

#[derive(Debug, PartialEq, Eq)]
pub enum LiveDiagnostic {
    Weight(WeightOverflow),
    Availability(Diagnostic),
    Split(SplitOverflow),
}

struct Live<'a, F> {
    base: &'a mut BaseLedger,
    inputs: &'a LedgerInputs<'a>,
    available: Availability<'a>,
    report: F,
}

impl<F: FnMut(LiveDiagnostic)> Live<'_, F> {
    fn amount(&mut self, key: Address) -> Result<i64, BaseStop> {
        self.base.amount(key, self.inputs, |event| {
            (self.report)(LiveDiagnostic::Weight(WeightOverflow::Lookup(key, event)))
        })
    }

    fn weight_overflow(&mut self, site: OverflowSite) {
        (self.report)(LiveDiagnostic::Weight(WeightOverflow::Change(site)));
    }
}

impl<F: FnMut(LiveDiagnostic)> SplitLedger<Result<i64, Stop>> for Live<'_, F> {
    fn balance(&mut self, vault: Address) -> Result<i64, Stop> {
        self.available
            .read(self.base, self.inputs.parameters, vault, |event| {
                (self.report)(LiveDiagnostic::Availability(event))
            })
    }

    fn apply(&mut self, movement: Movement, _: &mut i64) {
        self.base.apply(movement, || {
            (self.report)(LiveDiagnostic::Split(SplitOverflow::Row(movement)))
        });
    }

    fn overflow(&mut self, site: CounterOverflow) {
        (self.report)(LiveDiagnostic::Split(SplitOverflow::Counter(site)));
    }

    fn arithmetic(&mut self, site: SplitArithmetic) {
        (self.report)(LiveDiagnostic::Split(SplitOverflow::Arithmetic(site)));
    }
}

/// Read equity, capacity and the positive-delta weight prepass from the
/// ledger receiving the debit and credits. The request's two supplied
/// balances are ignored. Positions and auxiliary indices stay stable.
pub fn settle_live_split(
    req: &SplitRequest,
    state: &mut SplitState,
    base: &mut BaseLedger,
    inputs: &LedgerInputs<'_>,
    available: Availability<'_>,
    report: impl FnMut(LiveDiagnostic),
) -> Result<SplitOutcome, LiveStop> {
    let mut live = Live {
        base,
        inputs,
        available,
        report,
    };
    split_with_equity(
        req,
        state,
        (),
        &mut live,
        |result| result.map_err(LiveStop::Availability),
        |_, ledger, key| {
            ledger
                .amount(key)
                .map_err(|e| LiveStop::Amount(SplitStop::Initial(key, e)))
        },
        |state, key, delta, total, _, ledger| {
            let change =
                WeightChange::prepare(total, delta, || ledger.weight_overflow(OverflowSite::Total));
            if delta > 0 {
                let owner = owner(req);
                let children = if owner.mode == 2 {
                    req.child_vaults.as_slice()
                } else {
                    &[]
                };
                let mut sum = 0i64;
                for &address in std::iter::once(&owner.key).chain(children) {
                    let amount = ledger
                        .amount(address)
                        .map_err(|e| LiveStop::Amount(SplitStop::AfterDebit(address, e)))?;
                    let (next, overflow) = sat_add_i64(sum, amount);
                    if overflow {
                        ledger.weight_overflow(OverflowSite::ChildAmount);
                    }
                    sum = next;
                }
            }
            rewrite(state, key, change);
            Ok(())
        },
    )
}
