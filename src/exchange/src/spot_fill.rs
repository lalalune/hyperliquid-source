//! One crossing spot order through 0x23f208f on Linux node #115.
//! RE-010-node115-exchange-spot-fill.
use crate::{
    clock::ExchangeTime,
    orchestrator::Exchange,
    perp_fill_size::MatchContext,
    perp_match_fees::MatchFees,
    perp_match_size::OrderMatchSize,
    placement::PlacementFill,
    spot_book_entry::SpotBookOrder,
    spot_settlement::{SpotSettlement, SpotTrade},
    trading::OrderError,
    Address,
};
use action_wire::user::orders::Builder;
use node115_assets::{OverflowSink, Side, SpotAsset};
use node115_orderbook::OrderRecord;
use OrderError::InvalidLayout;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpotFillParticipant {
    pub user: Address,
    pub oid: u64,
    pub client_id: Option<[u8; 16]>,
    pub builder: Option<Builder>,
    /// Base and quote totals before the taker reservation.
    pub before: [u64; 2],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpotFill {
    pub placement: PlacementFill<SpotAsset>,
    pub price: u64,
    pub time: ExchangeTime,
    pub sides: [SpotFillParticipant; 2],
    /// A short maker total exits 0x3c0c8b0 before the first write.
    /// The caller still retains the fill and the taker reservation.
    pub settlement: Option<SpotSettlement>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpotMatch {
    pub size: OrderMatchSize,
    pub fill: Option<SpotFill>,
}

impl Exchange {
    /// Evaluate one selected maker. The book and maker queue have yet
    /// to consume this result. The balances are already updated.
    pub fn match_spot_maker(
        &self,
        pending: &SpotBookOrder,
        maker: &OrderRecord,
        remaining: u64,
        context: MatchContext<'_>,
        sink: &mut impl OverflowSink,
    ) -> Result<SpotMatch, OrderError> {
        let MatchContext {
            accounts,
            mode,
            maker: maker_builder,
            taker: taker_builder,
            time,
        } = context;
        let size = self.priced_spot_match(
            pending,
            maker,
            remaining,
            MatchFees {
                accounts,
                mode,
                maker: maker_builder,
                taker: taker_builder,
            },
        )?;
        let lots = size.fill_lots;
        if lots == 0 {
            return Ok(SpotMatch { size, fill: None });
        }
        let price = maker.limit_px.0;
        let asset = pending.asset;
        let taker = &pending.order;
        let pair = self
            .spot_meta
            .universe
            .get(asset.0 as usize)
            .ok_or(InvalidLayout)?;
        let participant = |user, oid, client_id, builder: Option<&Builder>| {
            let balances = accounts.rewards.spot.user_states.get(&user);
            SpotFillParticipant {
                user,
                oid,
                client_id,
                builder: builder.cloned(),
                before: [pair.base, pair.quote].map(|token| {
                    balances
                        .and_then(|b| b.get(&(token.0 as usize)))
                        .map_or(0, |b| b.total)
                }),
            }
        };
        let mut sides = [
            participant(taker.user, taker.oid, taker.cloid, taker_builder),
            participant(maker.user, maker.oid, maker.cloid, maker_builder),
        ];
        if taker.side == Side::Ask {
            sides.swap(0, 1);
        }
        let mut priority = [None; 2];
        if pending.priority != 0 {
            // At 0x22efc41 a failed conversion still marks priority present.
            let amount = match self.priority_charge(asset, pending.priority, price, lots) {
                Ok(value) => value,
                Err(OrderError::Status(_)) => 0,
                Err(error) => return Err(error),
            };
            priority[taker.side.as_u8() as usize] = Some(amount);
        }
        let notional = price
            .checked_mul(lots)
            .filter(|&n| n < i64::MAX as u64)
            .ok_or(InvalidLayout)?;
        let placement = PlacementFill {
            asset,
            lots,
            notional,
            priority,
            second_side: taker.side == Side::Ask,
        };
        // 0x23f2029 reserves the actual execution amount at the maker
        // price. The remainder is handled separately after the sweep.
        let (token, amount) = self.spot_reservation(asset, taker.side, price, lots)?;
        let spend = accounts
            .rewards
            .spot
            .user_states
            .get_mut(&taker.user)
            .and_then(|b| b.get_mut(&(token.0 as usize)))
            .ok_or(InvalidLayout)?;
        spend.hold = spend
            .hold
            .checked_add(amount.ok_or(InvalidLayout)?)
            .filter(|&v| v <= spend.total)
            .ok_or(InvalidLayout)?;
        let trade = SpotTrade {
            asset,
            price,
            lots,
            taker_side: taker.side,
            sides: sides.each_ref().map(|p| (p.user, p.builder.as_ref())),
        };
        let settlement = self.settle_spot_fill(accounts, trade, mode, sink)?;
        Ok(SpotMatch {
            size,
            fill: Some(SpotFill {
                placement,
                price,
                time,
                sides,
                settlement,
            }),
        })
    }
}
