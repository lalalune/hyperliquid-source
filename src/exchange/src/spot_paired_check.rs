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
