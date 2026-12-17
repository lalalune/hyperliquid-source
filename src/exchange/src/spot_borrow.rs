//! Class-four spot ask adjustment at 0x2bb2ec0 on Linux #115.
//! RE-010-node115-exchange-spot-borrow.
use crate::{
    orchestrator::Exchange,
    spot_orders::SpotOrder,
    trading::{OrderError, PreparedType},
    Address,
};
use action_dispatch::{
    account_preparation::Book, accounts::AccountState, selection::HandlerContext,
};
use node115_assets::{OverflowSink, Side, SpotAsset, Token, Wei};

/// The two fields of the health result that gate this particular request.
/// The +0x18 threshold distinguishes two states accepted by this caller.
#[derive(Clone, Copy, Debug)]
pub struct BorrowHealth {
    pub exposure: u64,
    pub limit_20: u64,
    pub limit_28: u64,
}

/// Successful alternatives returned by 0x3693bd0. Only tag one applies
/// the +8 lot bound. Tag two is represented by None and tag three by Err.
#[derive(Clone, Copy, Debug)]
pub struct BorrowTerms {
    pub lot_bound: Option<u64>,
    pub floor: u64,
    pub ceiling: u64,
    pub required: u64,
}

/// Position calculations at 0x2bbc750, 0x2bba100 and 0x3693bd0.
/// Each query sees the same user and reserve snapshot.
pub trait SpotBorrowRisk {
    fn health(&mut self, user: Address) -> Result<BorrowHealth, u8>;
    /// Operation three with the request settings at 0x2bb3103.
    fn amount(&mut self, user: Address, base: Token) -> Result<u64, u8>;
    fn terms(
        &mut self,
        user: Address,
        asset: SpotAsset,
        base: Token,
        quote: Token,
    ) -> Result<Option<BorrowTerms>, u8>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpotBorrowPlan {
    /// Tag two. The flag is passed through the ordinary placement closure.
    Ordinary { flag: bool },
    /// Tag three. The caller at 0x22e7b51 also continues with a clear flag.
    Failed(u8),
    /// Tag one forwards the replacement row and these three extra words.
    Adjusted {
        order: SpotOrder,
        base: Token,
        quote: Token,
        required: u64,
    },
}

pub struct SpotBorrowContext<'a> {
    pub user: Address,
    pub handler: &'a HandlerContext,
    pub accounts: &'a AccountState,
    pub book: &'a dyn Book,
}

impl Exchange {
    /// The caller at 0x22e7b12 enters only for a nonnegative extra word,
    /// after the shortfall pass has applied all cancellation side effects.
    pub fn spot_borrow_plan(
        &self,
        order: &SpotOrder,
        context: SpotBorrowContext<'_>,
        risk: &mut impl SpotBorrowRisk,
        sink: &mut impl OverflowSink,
    ) -> Result<SpotBorrowPlan, OrderError> {
        use SpotBorrowPlan::{Adjusted, Failed, Ordinary};
        let ordinary = Ordinary { flag: false };
        let SpotBorrowContext {
            user,
            handler,
            accounts,
            book,
        } = context;
        if !handler
            .borrow_lend
            .is_some_and(|flags| flags.enabled && !flags.block_borrow_and_withdraw)
        {
            return Ok(ordinary);
        }
        let pair = self
            .spot_meta
            .universe
            .get(order.asset.0 as usize)
            .ok_or(OrderError::InvalidLayout)?;
        let (base, quote) = (pair.base, pair.quote);
        let PreparedType::Limit(tif) = order.order_type else {
            return Ok(ordinary);
        };
        if order.lots == 0
            || order.side != Side::Ask
            || order.reduce_only
            || !book.blp_tokens().contains_key(&(base.0 as usize))
            || !book.blp_tokens().contains_key(&(quote.0 as usize))
        {
            return Ok(ordinary);
        }
        if *handler
            .transfer_classes
            .get(&user)
            .ok_or(OrderError::InvalidLayout)?
            != 4
            || handler.flag_7b8
        {
            return Ok(ordinary);
        }
        let health = match risk.health(user) {
            Ok(v) => v,
            Err(code) => return Ok(Failed(code)),
        };
        if health.exposure > health.limit_28 || health.exposure > health.limit_20 {
            return Ok(ordinary);
        }
        let amount = match risk.amount(user, base) {
            Ok(v) => v,
            Err(code) => return Ok(Failed(code)),
        };
        let (total, hold) = accounts
            .rewards
            .spot
            .user_states
            .get(&user)
            .and_then(|balances| balances.get(&(base.0 as usize)))
            .map_or((0, 0), |row| (row.total, row.hold));
        let available = Wei(total)
            .sat_sub(Wei(hold), sink)
            .sat_add(Wei(amount), sink);
        let Some(wei) = self
            .spot_meta
            .checked_sz_to_wei(base, order.lots)
            .map_err(OrderError::Metadata)?
        else {
            return Ok(ordinary);
        };
        if available.0 >= wei / 2 {
            return Ok(ordinary);
        }
        let terms = match risk.terms(user, order.asset, base, quote) {
            Ok(Some(terms)) if terms.required > amount => terms,
            Ok(_) => return Ok(ordinary),
            Err(code) => return Ok(Failed(code)),
        };
        let Some(notional) = order
            .price
            .checked_mul(order.lots)
            .filter(|&v| v < i64::MAX as u64)
        else {
            return Ok(ordinary);
        };
        if self.priority_quote(quote, notional)? < 1_000_000_000 {
            return Ok(ordinary);
        }
        let price = order.price.max(terms.floor);
        if matches!(tif, 0 | 2 | 4) || price > terms.ceiling {
            return Ok(Ordinary { flag: true });
        }
        // 0x2bb32fd compares the bound with the request. ADC adds one
        // only when the chosen bound was strictly below the request.
        let lots = match terms.lot_bound {
            Some(bound) if bound < order.lots => bound + 1,
            _ => order.lots,
        };
        Ok(Adjusted {
            order: SpotOrder {
                price,
                lots,
                ..*order
            },
            base,
            quote,
            required: terms.required,
        })
    }
}
