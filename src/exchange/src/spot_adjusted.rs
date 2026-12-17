//! Settlement inside an adjusted spot placement at 0x2c31c70.
//! RE-010-node115-exchange-spot-adjusted, Linux node #115.
use crate::{
    orchestrator::Exchange,
    placement::{Placement, PlacementRequest},
    spot_borrow::SpotBorrowRisk,
    spot_routing::{SpotRoute, SpotRouting},
    trading::OrderError,
    Address,
};
use action_dispatch::{
    account_preparation::{borrow_lend::Plan, Book},
    accounts::AccountState,
    selection::{Admission, HandlerContext},
};
use node115_assets::{OverflowKind, OverflowSink, SpotAsset, Token};

/// Only the live words of 0x369d2c0 used for the ratio comparison.
#[derive(Clone, Copy, Debug)]
pub struct SpotRatio {
    pub denominator: u64,
    pub numerator: u64,
}

impl SpotRatio {
    fn value(self) -> Option<f64> {
        (self.denominator != 0).then(|| self.numerator as f64 / self.denominator as f64)
    }
}

/// Words +8, +0x10 and +0x30 of the health result at 0x2a8a483.
#[derive(Clone, Copy, Debug)]
pub struct SpotHealth {
    pub exposure: u64,
    pub limit: u64,
    pub extra: u64,
}

impl SpotHealth {
    /// 0x4215880 requires each converted operand to fit a signed word.
    fn margin(self, user: Address, sink: &mut impl OverflowSink) -> Result<i64, OrderError> {
        let signed = |v| i64::try_from(v).map_err(|_| OrderError::InvalidLayout);
        let margin = signed(self.limit)? - signed(self.exposure)?;
        if user != [0xbb; 20] {
            return Ok(margin);
        }
        Ok(margin.checked_add(signed(self.extra)?).unwrap_or_else(|| {
            sink.report(OverflowKind::SignedAdd);
            i64::MAX
        }))
    }
}

/// Position calculations and withdrawal writes used by the adjusted path.
/// The first health read is on a snapshot and the final one on live state.
pub trait SpotSettlement<B: Book>: OverflowSink {
    type Update;
    fn ratio(&mut self, accounts: &AccountState, book: &B, user: Address) -> Result<SpotRatio, u8>;
    fn health(
        &mut self,
        accounts: &AccountState,
        book: &B,
        user: Address,
    ) -> Result<SpotHealth, u8>;
    /// Operation three, with an explicit amount. Tag two gives None.
    fn withdraw(
        &mut self,
        accounts: &AccountState,
        book: &B,
        user: Address,
        base: Token,
        required: u64,
    ) -> Result<Option<Plan<Self::Update>>, u8>;
    fn apply(
        &mut self,
        accounts: &mut AccountState,
        book: &mut B,
        user: Address,
        base: Token,
        plan: Plan<Self::Update>,
    );
    /// 0x2c32351 queries the user's spot state before optional logging.
    fn ratio_decreased(&mut self, accounts: &AccountState, user: Address);
}

impl Exchange {
    /// Run the full call sequence surrounding the market operation. The
    /// ordinary flag becomes zero for a replacement ask at 0x2c3215b.
    pub fn execute_spot_placement<B: Book, R: SpotBorrowRisk, S: OverflowSink>(
        &mut self,
        request: &PlacementRequest<'_, SpotAsset>,
        admission: &mut Admission<'_>,
        inputs: SpotRouting<'_, B, R, S>,
        settlement: &mut impl SpotSettlement<B>,
        market: impl FnOnce(
            &mut Self,
            &mut Admission<'_>,
            &mut B,
            &PlacementRequest<'_, SpotAsset>,
            bool,
        ) -> Result<Placement<SpotAsset>, OrderError>,
        diagnostic: impl FnOnce(&Admission<'_>, &HandlerContext, u32),
    ) -> Result<Placement<SpotAsset>, OrderError> {
        self.place_spot_in_account(
            request,
            admission,
            inputs,
            |ex, gate, _, book, row, route| {
                ex.settle_spot_order(row, gate, book, route, settlement, market)
            },
            diagnostic,
        )
    }

    /// Process a routed row. For ordinary placement the caller has
    /// already entered the normal account wrapper.
    pub fn settle_spot_order<B: Book, T>(
        &mut self,
        request: &PlacementRequest<'_, SpotAsset>,
        admission: &mut Admission<'_>,
        book: &mut B,
        route: SpotRoute,
        settlement: &mut impl SpotSettlement<B>,
        market: impl FnOnce(
            &mut Self,
            &mut Admission<'_>,
            &mut B,
            &PlacementRequest<'_, SpotAsset>,
            bool,
        ) -> Result<T, OrderError>,
    ) -> Result<T, OrderError> {
        use OrderError::SpotSettlement as Failure;
        let (base, quote, required) = match route {
            SpotRoute::Ordinary { flag } => return market(self, admission, book, request, flag),
            SpotRoute::Adjusted {
                base,
                quote,
                required,
            } => (base, quote, required),
        };
        let user = request.user;
        let before_ratio = settlement
            .ratio(admission.accounts, book, user)
            .map_err(Failure)?
            .value();
        let before = settlement
            .health(admission.accounts, book, user)
            .map_err(Failure)?
            .margin(user, settlement)?;
        // Once the snapshot succeeds, even a rejected withdrawal goes
        // through 0x2a8a000. Its failure overrides the saved reply.
        let saved = (|| {
            if required != 0 {
                if let Some(plan) = settlement
                    .withdraw(admission.accounts, book, user, base, required)
                    .map_err(Failure)?
                {
                    if plan.amount != required || plan.check_spot {
                        return Err(Failure(12));
                    }
                    settlement.apply(admission.accounts, book, user, base, plan);
                }
            }
            let reply = market(self, admission, book, request, false);
            for token in [quote, base] {
                admission
                    .restore_spot_borrow_token(user, book, token.0 as usize)
                    .map_err(OrderError::AccountState)?;
            }
            let after_ratio = settlement
                .ratio(admission.accounts, book, user)
                .map_err(Failure)?
                .value();
            if matches!((before_ratio,after_ratio),(Some(old),Some(new)) if old>new) {
                settlement.ratio_decreased(admission.accounts, user);
            }
            reply
        })();
        let after = settlement
            .health(admission.accounts, book, user)
            .map_err(Failure)?
            .margin(user, settlement)?;
        if after < 0 && after < before && user != [0xbb; 20] {
            self.outcome.affected.insert(user);
            if !admission.is_restricted(&user) {
                admission.accounts.added_restrictions.insert(user);
            }
        }
        saved
    }
}
