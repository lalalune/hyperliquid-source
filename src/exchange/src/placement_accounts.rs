//! Account operations immediately around a single placement on #115.
//! See RE-010-node115-exchange-placement-accounts.
use crate::{
    orchestrator::Exchange,
    perp_ledgers::{publish_user, TransferBalances},
    placement::{Placement, PlacementRequest},
    placement_gate::PlacementMarket,
    trading::OrderError,
};
use action_dispatch::{
    account_preparation::{Book, OrderLocation},
    accounts::AccountState,
    selection::{Admission, DispatchError, HandlerContext},
};
use node115_assets::{PerpAsset, Side, SpotAsset};

/// Keep the admitted account ledger live through placement and the
/// final priority debit. A complete admission also provides the trading
/// map, overrides and selector used by balance transfers.
pub trait PlacementState {
    fn accounts(&mut self) -> &mut AccountState;
}

impl PlacementState for AccountState {
    fn accounts(&mut self) -> &mut AccountState {
        self
    }
}

impl PlacementState for Admission<'_> {
    fn accounts(&mut self) -> &mut AccountState {
        self.accounts
    }
}

pub trait AccountMarket: PlacementMarket {
    type Rejection;
    fn preprocess(
        _: &PlacementRequest<'_, Self>,
        _: &mut Exchange,
        _: &mut AccountState,
        _: &HandlerContext,
    ) -> Result<(), OrderError> {
        Ok(())
    }
    fn perpetual(self) -> Option<PerpAsset> {
        None
    }
    fn location(self, exchange: &Exchange, side: Side) -> Result<OrderLocation, OrderError>;
    fn rejection(self, err: Self::Rejection) -> OrderError;
}

pub(crate) fn external_perp(asset: PerpAsset) -> u32 {
    match asset.0 {
        n @ 0..10000 => n as u32,
        n @ 10000..99_900_000 => n as u32 + 100_000,
        _ => u32::MAX,
    }
}

impl AccountMarket for PerpAsset {
    /// Live first word of the market error at 0x2c3cddc.
    type Rejection = u64;
    fn perpetual(self) -> Option<PerpAsset> {
        Some(self)
    }
    fn location(self, _: &Exchange, _: Side) -> Result<OrderLocation, OrderError> {
        Ok(OrderLocation::Perpetual(self.pdi().0 as usize))
    }
    fn rejection(self, reason: u64) -> OrderError {
        let external = external_perp(self);
        OrderError::Market { external, reason }
    }
}

impl AccountMarket for SpotAsset {
    type Rejection = OrderError;
    fn preprocess(
        request: &PlacementRequest<'_, Self>,
        exchange: &mut Exchange,
        accounts: &mut AccountState,
        context: &HandlerContext,
    ) -> Result<(), OrderError> {
        let now = context.now.and_then(|moment| {
            let (days, seconds, nanos) = moment.parts();
            crate::clock::ExchangeTime::from_words([
                l1_shared::daycount_date::node115_date_from_ce_days(days),
                seconds,
                nanos,
            ])
        });
        exchange.dispatch_spot_shortfall(
            request.order,
            accounts,
            context,
            request.user,
            now,
            |ex, accounts, row, time| {
                ex.cancel_spot_order(accounts, row, time, &mut node115_assets::NoopOverflowSink)
                    .map(|_| ())
            },
        )
    }
    fn location(self, exchange: &Exchange, side: Side) -> Result<OrderLocation, OrderError> {
        let pair = exchange
            .spot_meta
            .universe
            .get(self.0 as usize)
            .ok_or(OrderError::InvalidLayout)?;
        let token = match side {
            Side::Bid => pair.quote,
            Side::Ask => pair.base,
        };
        Ok(OrderLocation::Spot(token.0 as usize))
    }
    fn rejection(self, error: OrderError) -> OrderError {
        error
    }
}

impl Exchange {
    /// Run one inner book operation on a dispatcher-checked order. Spot
    /// runs the shortfall pass before 0x2c3b470. This entry returns the
    /// placement reply only. Use place_spot_in_account for the +0x7bc path.
    pub fn place_in_account<A: AccountMarket, B: Book>(
        &mut self,
        request: &PlacementRequest<'_, A>,
        admission: &mut Admission<'_>,
        context: &HandlerContext,
        book: &mut B,
        operation: impl FnOnce(
            &mut Self,
            &mut Admission<'_>,
            &mut B,
            &PlacementRequest<'_, A>,
        ) -> Result<Placement<A>, A::Rejection>,
    ) -> Result<Placement<A>, OrderError> {
        A::preprocess(request, self, admission.accounts, context)?;
        self.with_placement_account(request, admission, context, book, |ex, gate, book| {
            operation(ex, gate, book, request).map_err(|error| request.order.asset.rejection(error))
        })
    }

    pub(crate) fn with_placement_account<A: AccountMarket, B: Book, R>(
        &mut self,
        request: &PlacementRequest<'_, A>,
        admission: &mut Admission<'_>,
        context: &HandlerContext,
        book: &mut B,
        operation: impl FnOnce(&mut Self, &mut Admission<'_>, &mut B) -> Result<R, OrderError>,
    ) -> Result<R, OrderError> {
        let asset = request.order.asset;
        let location = asset.location(self, request.order.side)?;
        let user = request.user;
        let mut before = TransferBalances::read(book, admission.accounts, user);
        let result = admission.with_order_account(
            request.user,
            context,
            book,
            location,
            self.global_settings.dex_abstraction_enabled,
            |gate, book| {
                let prepared = std::mem::take(&mut before).apply(self, book, gate.accounts, user);
                let mut saved = prepared.and_then(|()| operation(self, gate, book));
                if let Some(asset) = asset.perpetual() {
                    if let Err(error) = publish_user(self, book, gate.accounts, asset, user) {
                        saved = Err(error);
                    }
                }
                before = TransferBalances::read(book, gate.accounts, user);
                (saved, self.global_settings.dex_abstraction_enabled)
            },
        );
        // Restoration also runs when the market rejects the order.
        before.apply(self, book, admission.accounts, user)?;
        match result {
            Ok(saved) => saved,
            Err(DispatchError::Rejected(tag)) => Err(OrderError::Status(tag)),
            Err(fault) => Err(OrderError::AccountState(fault)),
        }
    }
}
