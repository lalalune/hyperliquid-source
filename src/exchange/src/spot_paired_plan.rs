//! Paired operation passed to 0x2c22790 on Linux #115.
//! RE-010-node115-exchange-spot-paired-plan.
use crate::{
    orchestrator::Exchange,
    outcome::OutcomeState,
    outcome_orders::OUTCOME_UNIT,
    spot_orders::SpotOrder,
    spot_paired_scan::SpotPairedScan,
    trading::{OrderError, PreparedType},
    Address,
};
use action_dispatch::{accounts::AccountState, selection::Admission};
use node115_assets::{OverflowSink, Px, Side, SpotAsset, Sz, Token, Wei};

/// Live fields of the 0x98-byte operation and its accompanying order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpotPairedPlan {
    pub primary: SpotOrder,
    pub outcome_id: u64,
    pub cancel: Vec<(SpotAsset, u64)>,
    pub operation: SpotPairedOperation,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpotPairedOperation {
    Inverse {
        order: SpotOrder,
        amounts: Vec<(Token, Wei)>,
        quote: (Token, Wei),
    },
    Direct,
    PostOnlyCross,
}

impl Exchange {
    /// Continue the two scan inputs from SpotPretrade::Paired. The caller
    /// still owns execution, including the pending self cancellations.
    pub fn plan_spot_pair(
        &mut self,
        order: &SpotOrder,
        books: [SpotAsset; 2],
        user: Address,
        admission: &mut Admission<'_>,
        sink: &mut impl OverflowSink,
        diagnostic: impl FnOnce(&OutcomeState, &Admission<'_>, u32),
    ) -> Result<SpotPairedPlan, OrderError> {
        let scan = self.scan_spot_pair(order, books, user, admission.accounts, sink)?;
        let base = self.spot_meta.universe[order.asset.0 as usize].base;
        let Some(&outcome_id) = self.spot_orders.token_outcomes.get(&base) else {
            return Err(self.reject_spot_pair(user, admission, diagnostic));
        };
        let (operation, cancel) = match scan {
            SpotPairedScan::Direct { cancel } => (SpotPairedOperation::Direct, cancel),
            SpotPairedScan::PostOnlyCross => (SpotPairedOperation::PostOnlyCross, Vec::new()),
            SpotPairedScan::Failed(_) => {
                return Err(self.reject_spot_pair(user, admission, diagnostic))
            }
            SpotPairedScan::Inverse {
                price,
                lots,
                cancel,
            } => {
                let asset = books[order.side.opposite().as_u8() as usize];
                let Some(op) =
                    self.inverse_spot_operation(order, asset, price, lots, admission.accounts)?
                else {
                    return Err(self.reject_spot_pair(user, admission, diagnostic));
                };
                (op, cancel)
            }
        };
        Ok(SpotPairedPlan {
            primary: *order,
            outcome_id,
            cancel,
            operation,
        })
    }

    // 0x22e9798..0x22e99bc. Failed quantity conversions use the common
    // preparation rejection. Metadata bounds are a separate invariant.
    fn inverse_spot_operation(
        &self,
        order: &SpotOrder,
        asset: SpotAsset,
        price: Px,
        lots: Sz,
        accounts: &AccountState,
    ) -> Result<Option<SpotPairedOperation>, OrderError> {
        let Ok(inverted) = self.paired_price(order.asset, price, accounts) else {
            return Ok(None);
        };
        if lots.0 > (i64::MAX as u64) / OUTCOME_UNIT {
            return Ok(None);
        }
        let market = self.spot_meta.universe[order.asset.0 as usize];
        let other = self
            .spot_meta
            .universe
            .get(asset.0 as usize)
            .ok_or(OrderError::InvalidLayout)?;
        let quote = (market.quote, Wei(lots.0 * OUTCOME_UNIT));
        let mut amounts = Vec::new();
        match order.side {
            Side::Ask => amounts.push(quote),
            Side::Bid => {
                for token in [market.base, other.base] {
                    let unit = self
                        .spot_meta
                        .tokens
                        .get(token.0 as usize)
                        .ok_or(OrderError::InvalidLayout)?
                        .wei_per_sz()
                        .map_err(OrderError::Metadata)?;
                    let Some(amount) = lots.0.checked_mul(unit) else {
                        return Ok(None);
                    };
                    amounts.push((token, Wei(amount)));
                }
            }
        }
        Ok(Some(SpotPairedOperation::Inverse {
            order: SpotOrder {
                asset,
                side: order.side.opposite(),
                lots: lots.0,
                price: inverted.0,
                order_type: PreparedType::Limit(1),
                ..*order
            },
            amounts,
            quote,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use action_dispatch::outcome::Outcome;
    use node115_assets::{SpotPairMeta, SpotTokenMeta};

    #[test]
    fn paired_bid_converts_each_base_and_bounds_the_quote() {
        let mut exchange = Exchange::new();
        let mut accounts = AccountState::default();
        exchange.spot_meta.universe = [1, 3]
            .map(|k| SpotPairMeta {
                base: Token(k),
                quote: Token(2),
            })
            .into();
        exchange.spot_meta.tokens = vec![
            SpotTokenMeta {
                sz_decimals: 0,
                wei_decimals: 2
            };
            4
        ];
        exchange.spot_meta.tokens[3].wei_decimals = 5;
        exchange.spot_orders.token_outcomes.insert(Token(3), 41);
        accounts.outcomes.outcomes.insert(
            41,
            Outcome {
                tokens: [1, 3],
                ..Default::default()
            },
        );
        accounts.outcomes.token_spot_pairs.insert(1, vec![0]);
        let primary = SpotOrder {
            asset: SpotAsset(1),
            price: 99_999_000,
            lots: 9,
            order_type: PreparedType::Limit(2),
            side: Side::Bid,
            reduce_only: true,
            client_id: Some([4; 16]),
        };
        let build = |lots| {
            exchange
                .inverse_spot_operation(&primary, SpotAsset(0), Px(45_000_000), Sz(lots), &accounts)
                .unwrap()
        };
        assert_eq!(
            build(6),
            Some(SpotPairedOperation::Inverse {
                order: SpotOrder {
                    asset: SpotAsset(0),
                    price: 55_000_000,
                    lots: 6,
                    order_type: PreparedType::Limit(1),
                    side: Side::Ask,
                    ..primary
                },
                amounts: vec![(Token(3), Wei(600_000)), (Token(1), Wei(600))],
                quote: (Token(2), Wei(600_000_000)),
            })
        );
        assert!(build(92_233_720_368).is_some());
        assert!(build(92_233_720_369).is_none());
    }
}
