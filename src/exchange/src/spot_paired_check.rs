//! Common post-placement check at 0x3c090e0 on Linux #115.
//! RE-010-node115-exchange-spot-paired-check.
use crate::{
    orchestrator::Exchange, outcome_orders::single_pair, placement::Placement,
    spot_orders::SpotOrder, trading::OrderError,
};
use action_dispatch::accounts::AccountState;
use node115_assets::{OverflowSink, SpotAsset, Sz};

impl Exchange {
    /// Check the live books after a paired operation. A market error
    /// supplies None. Only status 0x25 preserves the pending reply.
    pub fn spot_pair_reply_status(
        &self,
        order: &SpotOrder,
        reply: Option<&Placement<SpotAsset>>,
        accounts: &AccountState,
        sink: &mut impl OverflowSink,
    ) -> Result<u8, OrderError> {
        let market = self
            .spot_meta
            .universe
            .get(order.asset.0 as usize)
            .ok_or(OrderError::InvalidLayout)?;
        let Some(id) = self.spot_orders.token_outcomes.get(&market.base) else {
            return Ok(3);
        };
        let mut first = None;
        if let Some(placement) = reply {
            // 0x3c091d0 visits every size before checking the order tag.
            // Only overflow reports survive this accumulation.
            let mut total = Sz(0);
            for fill in &placement.fills {
                total = total.sat_add(Sz(fill.lots), sink);
            }
            if order.lots == 0 {
                return Ok(5);
            }
            first = placement.fills.first().map(|fill| fill.asset);
        }
        let Some(row) = accounts.outcomes.outcomes.get(id) else {
            return Ok(4);
        };
        let mut status = 0x25;
        for (index, token) in row.tokens.into_iter().enumerate() {
            let Some(asset) = single_pair(&accounts.outcomes, token) else {
                if status == 0x25 {
                    status = 0;
                }
                continue;
            };
            // 0x469f72a. With no first fill the second token is inverted.
            if first.map_or(index == 0, |filled| asset == filled) {
                continue;
            }
            let Some(book) = self.spot_orders.books.get(&asset) else {
                continue;
            };
            let (bid, ask) = book.bbo();
            // Both sides and both books are visited. The earliest
            // failure wins, in token order then bid before ask.
            for price in [bid, ask].into_iter().flatten() {
                if let Err(code) = self.paired_price(asset, price, accounts) {
                    if status == 0x25 {
                        status = code;
                    }
                }
            }
        }
        Ok(status)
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
