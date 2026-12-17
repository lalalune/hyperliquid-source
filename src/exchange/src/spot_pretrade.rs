//! Single-book spot placement and entry to paired outcome books at
//! 0x22e8390. RE-010-node115-exchange-spot-pretrade on Linux #115.
use crate::{
    orchestrator::Exchange,
    outcome::OutcomeState,
    outcome_orders::{single_pair, OUTCOME_TICK, OUTCOME_UNIT},
    placement::{Placement, PlacementRequest},
    spot_orders::SpotOrder,
    trading::OrderError,
};
use action_dispatch::selection::Admission;
use node115_assets::{Side, SpotAsset};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpotPretrade {
    Executed(Placement<SpotAsset>),
    /// The two indices at 0x22e85ba are in scan order. The order
    /// carries the submitted asset and the capped limit price.
    Paired {
        order: SpotOrder,
        books: [SpotAsset; 2],
    },
}

impl Exchange {
    /// Dispatch a prepared row after account admission. On ordinary
    /// markets, process the deferred records even when the book rejects.
    /// Paired orders continue at the two-book scan.
    pub fn dispatch_spot_book<E>(
        &mut self,
        request: &PlacementRequest<'_, SpotAsset>,
        admission: &mut Admission<'_>,
        flag: bool,
        market: impl FnOnce(
            &mut Self,
            &mut Admission<'_>,
            &PlacementRequest<'_, SpotAsset>,
            &mut Vec<E>,
        ) -> Result<Placement<SpotAsset>, [u64; 4]>,
        effects: impl FnOnce(&mut Self, &mut Admission<'_>, Vec<E>),
        diagnostic: impl FnOnce(&OutcomeState, &Admission<'_>, u32),
    ) -> Result<SpotPretrade, OrderError> {
        self.with_spot_book(
            request,
            admission,
            |ex, admission| {
                let asset = request.order.asset;
                let mut pending = Vec::new();
                let result = market(ex, admission, request, &mut pending);
                effects(ex, admission, pending);
                match result {
                    Ok(placement) => Ok(placement),
                    Err(words) => Err(OrderError::SpotMarket {
                        external: ex.external_spot(asset, admission.accounts)?,
                        flag,
                        words,
                    }),
                }
            },
            diagnostic,
        )
    }

    pub(crate) fn with_spot_book(
        &mut self,
        request: &PlacementRequest<'_, SpotAsset>,
        admission: &mut Admission<'_>,
        ordinary: impl FnOnce(&mut Self, &mut Admission<'_>) -> Result<Placement<SpotAsset>, OrderError>,
        diagnostic: impl FnOnce(&OutcomeState, &Admission<'_>, u32),
    ) -> Result<SpotPretrade, OrderError> {
        let mut order = *request.order;
        let asset = order.asset;
        let base = self
            .spot_meta
            .universe
            .get(asset.0 as usize)
            .ok_or(OrderError::InvalidLayout)?
            .base;
        // 0x3c0f670 checks the fixed set even when the reverse map is empty.
        let fixed = self.spot_orders.classified.contains(&base);
        let id = self.spot_orders.token_outcomes.get(&base);
        if !fixed && id.is_none() {
            return ordinary(self, admission).map(SpotPretrade::Executed);
        }

        let rows = &admission.accounts.outcomes;
        if let Some(row) = id.filter(|_| !fixed).and_then(|id| rows.outcomes.get(id)) {
            order.price = order.price.min(OUTCOME_UNIT - OUTCOME_TICK);
            let base = base.0 as usize;
            let other = row.tokens[usize::from(row.tokens[0] == base)];
            if other >= self.spot_meta.tokens.len() {
                return Err(OrderError::InvalidLayout);
            }
            if let Some(inverse) =
                single_pair(rows, other).filter(|_| other != base && order.lots != 0)
            {
                let books = match order.side {
                    Side::Bid => [asset, inverse],
                    Side::Ask => [inverse, asset],
                };
                return Ok(SpotPretrade::Paired { order, books });
            }
        }
        // The converted error is common to fixed, stale, ambiguous
        // and unsized rows. The diagnostic sees the old restriction set.
        Err(self.reject_spot_pair(request.user, admission, diagnostic))
    }

    pub(super) fn reject_spot_pair(
        &mut self,
        user: crate::Address,
        admission: &mut Admission<'_>,
        diagnostic: impl FnOnce(&OutcomeState, &Admission<'_>, u32),
    ) -> OrderError {
        admission.accounts.outcomes.paused = true;
        let word = self
            .outcome
            .record_failure(Some(user), |state, code| diagnostic(state, admission, code));
        if user != [0; 20] && !admission.is_restricted(&user) {
            admission.accounts.added_restrictions.insert(user);
        }
        OrderError::Status(word)
    }
}
