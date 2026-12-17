//! RE-010 #3919. Status checks after paired spot placement on node #115.
use super::{single_pair, Exchange, OrderError, SpotAsset, SpotOrder, State, OUTCOME_UNIT};
use crate::placement::Placement;
use action_dispatch::accounts::AccountState;
use node115_assets::{OverflowSink, Sz};
use std::cmp::Ordering;

impl Exchange {
    /// 0x3c090e0. Pass the successful placement, or None for a market error.
    /// Callers compare the returned byte with 0x25. InvalidLayout represents
    /// an out-of-range index, outside the native status path.
    pub fn spot_pair_reply_status(
        &self,
        order: &SpotOrder,
        reply: Option<&Placement<SpotAsset>>,
        accounts: &AccountState,
        sink: &mut impl OverflowSink,
    ) -> Result<u8, OrderError> {
        let rows = &accounts.outcomes;
        let base = self
            .spot_meta
            .universe
            .get(order.asset.0 as usize)
            .ok_or(OrderError::InvalidLayout)?
            .base;
        let Some(id) = self.spot_orders.token_outcomes.get(&base) else {
            return Ok(3);
        };

        let first = match reply {
            None => None,
            Some(placement) => {
                // Only the overflow reports escape the loop at 0x3c091d0.
                placement
                    .fills
                    .iter()
                    .fold(Sz(0), |sum, f| sum.sat_add(Sz(f.lots), sink));
                if order.lots == 0 {
                    return Ok(5);
                }
                placement.fills.first().map(|f| f.asset)
            }
        };
        let Some(outcome) = rows.outcomes.get(id) else {
            return Ok(4);
        };

        // Both calls precede status selection at 0x3c0935a.
        let mut failure = None;
        for (side, token) in outcome.tokens.into_iter().enumerate() {
            if token >= self.spot_meta.tokens.len() {
                return Err(OrderError::InvalidLayout);
            }
            let Some(asset) = single_pair(rows, token) else {
                failure.get_or_insert(0);
                continue;
            };
            if asset.0 as usize >= self.spot_meta.universe.len() {
                return Err(OrderError::InvalidLayout);
            }
            if first.map_or(side == 0, |filled| filled == asset) {
                continue;
            }
            let (bid, ask, _) = self.levels(asset);
            for price in [bid, ask].into_iter().filter(|&p| p != 0) {
                if let Some(code) = self.complement_failure(rows, asset, price)? {
                    failure.get_or_insert(code);
                }
            }
        }
        Ok(failure.unwrap_or(0x25))
    }

    // 0x3c06980 re-resolves the book's own base. Quote fallback only
    // needs availability, but the reply distinguishes each failure.
    fn complement_failure(
        &self,
        rows: &State,
        asset: SpotAsset,
        price: u64,
    ) -> Result<Option<u8>, OrderError> {
        let base = self.spot_meta.universe[asset.0 as usize].base;
        let Some(id) = self.spot_orders.token_outcomes.get(&base) else {
            return Ok(Some(3));
        };
        let Some(row) = rows.outcomes.get(id) else {
            return Ok(Some(4));
        };
        let Some(other) = row.tokens.into_iter().find(|&t| t != base.0 as usize) else {
            return Ok(Some(1));
        };
        if other >= self.spot_meta.tokens.len() {
            return Err(OrderError::InvalidLayout);
        }
        if single_pair(rows, other).is_none() {
            return Ok(Some(0));
        }
        Ok(match price.cmp(&OUTCOME_UNIT) {
            Ordering::Less => None,
            Ordering::Equal => Some(9),
            Ordering::Greater => Some(8),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{placement::PlacementFill, trading::PreparedType};
    use action_dispatch::outcome::Outcome;
    use node115_assets::{
        NoopOverflowSink, OverflowKind, Px, RecordingOverflowSink, Side, SpotPairMeta,
        SpotTokenMeta, Token,
    };
    use node115_orderbook::{tif_name_codec::Tif, InsertOrderRequest};

    #[test]
    fn first_fill_selects_the_market_while_every_lot_counts() {
        let mut exchange = Exchange::new();
        let mut accounts = AccountState::default();
        exchange.spot_meta.tokens = vec![
            SpotTokenMeta {
                sz_decimals: 0,
                wei_decimals: 8
            };
            4
        ];
        exchange.spot_meta.universe = [1, 3]
            .map(|i| SpotPairMeta {
                base: Token(i),
                quote: Token(0),
            })
            .into();
        accounts.outcomes.outcomes.insert(
            41,
            Outcome {
                tokens: [1, 3],
                ..Default::default()
            },
        );
        for (i, token) in [1, 3].into_iter().enumerate() {
            exchange.spot_orders.token_outcomes.insert(Token(token), 41);
            accounts
                .outcomes
                .token_spot_pairs
                .insert(token as usize, vec![i]);
        }
        let row = InsertOrderRequest {
            builder: None,
            oid: 8,
            user: [1; 20],
            side: Side::Ask,
            limit_px: Px(100_000_000),
            sz: Sz(1),
            tif: Tif::Gtc,
            reduce_only: false,
            timestamp: 0,
            cloid: None,
        };
        exchange
            .spot_orders
            .book_mut(SpotAsset(1))
            .append_resting(&row, row.sz, None, &mut NoopOverflowSink)
            .unwrap();
        let order = SpotOrder {
            asset: SpotAsset(0),
            price: 7_000_000,
            lots: 7,
            side: Side::Ask,
            order_type: PreparedType::Limit(1),
            reduce_only: false,
            client_id: None,
        };
        let mut reply = Placement {
            oid: 1,
            client_id: None,
            check_resting_priority: false,
            fills: [(1, u64::MAX), (0, 1)]
                .map(|(id, lots)| PlacementFill {
                    asset: SpotAsset(id),
                    lots,
                    notional: 1,
                    priority: [None; 2],
                    second_side: false,
                })
                .into(),
        };
        let mut sink = RecordingOverflowSink::default();
        assert_eq!(
            exchange.spot_pair_reply_status(&order, Some(&reply), &accounts, &mut sink),
            Ok(0x25)
        );
        assert_eq!(sink.events, [OverflowKind::UnsignedAdd]);
        reply.fills.reverse();
        assert_eq!(
            exchange.spot_pair_reply_status(&order, Some(&reply), &accounts, &mut sink),
            Ok(9)
        );
        assert_eq!(
            exchange.spot_pair_reply_status(&order, None, &accounts, &mut sink),
            Ok(9)
        );
        assert_eq!(sink.events, [OverflowKind::UnsignedAdd; 2]);
    }
}
