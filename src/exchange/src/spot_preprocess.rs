//! Spot collateral shortfall at 0x2bb33a0 on Linux node #115.
//! RE-010-node115-exchange-spot-preprocess.
use crate::{
    clock::ExchangeTime,
    orchestrator::Exchange,
    spot_orders::SpotOrder,
    trading::{OrderError, PreparedType},
    Address,
};
use action_dispatch::{accounts::AccountState, selection::HandlerContext};
use node115_assets::{Side, SpotAsset, Token};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpotCancellation {
    pub asset: SpotAsset,
    pub user: Address,
    pub oid: u64,
    pub code: u8,
}

/// Inputs at 0x22e7b0d. The independent +0x48 vector is empty but
/// present for the ordinary spot placement collector at 0x270403f.
pub struct SpotPreprocess<'a> {
    pub handler: &'a HandlerContext,
    pub user: Address,
    pub now: ExchangeTime,
    pub present: bool,
}

impl Exchange {
    /// 0x3c479c0. A product overflow leaves the amount absent.
    pub fn spot_reservation(
        &self,
        asset: SpotAsset,
        side: Side,
        price: u64,
        lots: u64,
    ) -> Result<(Token, Option<u64>), OrderError> {
        let pair = self
            .spot_meta
            .universe
            .get(asset.0 as usize)
            .ok_or(OrderError::InvalidLayout)?;
        Ok(match side {
            Side::Bid => (pair.quote, price.checked_mul(lots)),
            Side::Ask => (
                pair.base,
                self.spot_meta
                    .checked_sz_to_wei(pair.base, lots)
                    .map_err(OrderError::Metadata)?,
            ),
        })
    }

    /// Collect the entire list before dispatching the first cancellation.
    /// A rejected cancellation leaves the remaining calls in place.
    pub fn preprocess_spot_order(
        &mut self,
        order: &SpotOrder,
        accounts: &mut AccountState,
        context: SpotPreprocess<'_>,
        mut cancel: impl FnMut(&mut Self, &mut AccountState, SpotCancellation) -> Result<(), OrderError>,
    ) -> Result<(), OrderError> {
        let SpotPreprocess {
            handler,
            user,
            now,
            present,
        } = context;
        if !present {
            return Ok(());
        }
        self.dispatch_spot_shortfall(
            order,
            accounts,
            handler,
            user,
            Some(now),
            |ex, accounts, row, _| cancel(ex, accounts, row),
        )
    }

    pub(crate) fn dispatch_spot_shortfall(
        &mut self,
        order: &SpotOrder,
        accounts: &mut AccountState,
        handler: &HandlerContext,
        user: Address,
        now: Option<ExchangeTime>,
        mut cancel: impl FnMut(
            &mut Self,
            &mut AccountState,
            SpotCancellation,
            ExchangeTime,
        ) -> Result<(), OrderError>,
    ) -> Result<(), OrderError> {
        if !self.spot_orders.cancel_on_shortfall
            || !matches!(order.order_type, PreparedType::Limit(1..=3))
            || order.lots == 0
        {
            return Ok(());
        }
        let (token, Some(required)) =
            self.spot_reservation(order.asset, order.side, order.price, order.lots)?
        else {
            return Ok(());
        };
        let (total, hold) = accounts
            .rewards
            .spot
            .user_states
            .get(&user)
            .and_then(|balances| balances.get(&(token.0 as usize)))
            .map_or((0, 0), |row| (row.total, row.hold));
        if hold.checked_add(required).is_some_and(|cost| cost <= total) {
            return Ok(());
        }
        let class = handler
            .transfer_classes
            .get(&user)
            .ok_or(OrderError::InvalidLayout)?;
        if match *class {
            4 => !handler.flag_7b8,
            other => other > 1 && !handler.flag_7b9,
        } {
            return Ok(());
        }
        let now = now.ok_or(OrderError::AccountState(
            action_dispatch::selection::DispatchError::MissingTime,
        ))?;
        let mut pending = Vec::new();
        let mut collect = |asset: SpotAsset| -> Result<(), OrderError> {
            let pair = self
                .spot_meta
                .universe
                .get(asset.0 as usize)
                .ok_or(OrderError::InvalidLayout)?;
            let Some(book) = self.spot_orders.books.get(&asset) else {
                return Ok(());
            };
            for oid in book.user_order_ids(&user) {
                let Some(row) = book.get_order(oid) else {
                    continue;
                };
                let consumed = match row.side {
                    Side::Bid => pair.quote,
                    Side::Ask => pair.base,
                };
                if !row.reduce_only && consumed == token {
                    pending.push(SpotCancellation {
                        asset,
                        user,
                        oid,
                        code: 39,
                    });
                }
            }
            Ok(())
        };
        if self.spot_orders.quote_halted.get(&token) == Some(&false) {
            for &asset in self.spot_orders.books.keys() {
                collect(asset)?;
            }
        } else {
            if token.0 as usize >= self.spot_meta.tokens.len() {
                return Err(OrderError::InvalidLayout);
            }
            if let Some(pairs) = self.spot_orders.token_pairs.get(&token) {
                for &asset in pairs {
                    collect(asset)?;
                }
            }
        }
        let count = self.spot_orders.request_counts.entry(user).or_default();
        *count = count.saturating_add(pending.len() as u64);
        self.spot_orders.request_times.insert(user, now);
        for row in pending {
            match cancel(self, accounts, row, now) {
                Ok(())
                | Err(OrderError::Status(_))
                | Err(OrderError::Market { .. })
                | Err(OrderError::SpotCancel { .. }) => (),
                Err(fault) => return Err(fault),
            }
        }
        Ok(())
    }
}
