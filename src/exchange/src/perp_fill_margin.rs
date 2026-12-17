//! Candidate fill and paired margin tests on node #115 at 0x4486790.
//! See RE-010-node115-exchange-perp-fill-margin.
use crate::{
    clock::ExchangeTime,
    funding_settlement::FundingAccount,
    orchestrator::{Exchange, PerpDexClearinghouse},
    perp_match_entry::PerpMatchEntry,
    perp_match_fees::MatchFees,
    perp_match_size::{MakerStatus, OrderMatchSize},
    placement_accounts::AccountMarket,
    trading::OrderError,
    Address,
};
use action_dispatch::vault::netting::position::{Change, Position, Stop};
use action_wire::user::orders::Builder;
use clearinghouse::{
    margin_user_state::{MarginRequirement, MarginTableStore},
    position_risk::{evaluate_margin_test, MarginTestInput, MarginTestOutcome},
};
use dex_registry::registry::Pdi;
use node115_assets::{PerpAsset, Side};
use node115_orderbook::OrderRecord;
use OrderError::InvalidLayout;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FillParticipant {
    pub user: Address,
    pub before: i64,
    pub oid: u64,
    pub client_id: Option<[u8; 16]>,
    pub builder: Option<Builder>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerpFill {
    /// Bid and ask respectively, regardless of time priority.
    pub sides: [FillParticipant; 2],
    pub asset: PerpAsset,
    pub price: u64,
    pub lots: u64,
    pub notional: u64,
    pub time: ExchangeTime,
    pub taker_side: Side,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerpMatch {
    pub maker: MakerStatus,
    pub taker_error: Option<OrderError>,
    pub taker_lots: u64,
    pub fill: Option<PerpFill>,
}

impl PerpDexClearinghouse {
    // 0x469b990 calls 0x448bc30 with a stack copy of the position. A
    // negative result from either leg leaves both live balances unchanged.
    fn fill_margin(&self, fill: &PerpFill, side: Side) -> Result<bool, OrderError> {
        let user = fill.sides[side.as_u8() as usize].user;
        let asset = fill.asset;
        let empty = FundingAccount::default();
        let account = self.funding.accounts.get(&user).unwrap_or(&empty);
        let (value, required) = self.cross_margin(
            account,
            user,
            asset,
            MarginRequirement::Initial,
            &MarginTableStore::new(),
        )?;
        let available = value.saturating_sub(required).max(0);
        let Some(floor) = account.cross_balance.checked_sub(available) else {
            return Ok(false);
        };
        let current = self.trade_position(account, user, asset)?;
        let mut position = Position {
            mode: u32::from(current.is_isolated),
            divisor: current.leverage,
            size: current.szi,
            accumulator: current.raw_usd,
            word38: u64::from(current.margin_table_id),
            ..Default::default()
        };
        let unit = *self
            .oracle_prices
            .get(asset.local_index() as usize)
            .filter(|&&v| v >= 0)
            .ok_or(OrderError::MissingOracle(asset))?;
        let quantity = i64::try_from(fill.lots).map_err(|_| InvalidLayout)?;
        let delta = if side == Side::Bid {
            quantity
        } else {
            -quantity
        };
        let change = Change {
            price: fill.price,
            delta,
            balance: account.cross_balance,
            floor,
            cap: unit as u64,
        };
        let extra = match position.update(change, &mut Vec::new()) {
            Ok(value) => value,
            Err(Stop::Rejected) => return Ok(false),
            Err(Stop::ZeroDivisor | Stop::FeeOutOfRange) => return Err(InvalidLayout),
        };
        let outcome = evaluate_margin_test(MarginTestInput {
            route_a: value,
            route_b: required,
            account_acc: account.cross_balance,
            eval_tag: position.mode as u8,
            extra,
            unit,
            delta,
            third: position.size,
            second: position.accumulator,
        })
        .ok_or(InvalidLayout)?;
        Ok(outcome == MarginTestOutcome::Pass)
    }
}

impl Exchange {
    /// Construct the ordinary matched fill and evaluate both participants.
    /// The book and the funding and fee ledgers are untouched at this point.
    pub fn prepare_perp_match(
        &self,
        entry: &PerpMatchEntry,
        maker: &OrderRecord,
        remaining: u64,
        fees: MatchFees<'_>,
        time: ExchangeTime,
    ) -> Result<PerpMatch, OrderError> {
        let selected = self.priced_perp_match(entry, maker, remaining, fees)?;
        self.check_perp_fill(entry, maker, selected, fees, time)
    }

    /// 0x23f5875 and the two timed paths. The caller provides the size
    /// decision from the current head at the actual opposing price.
    pub fn check_perp_fill(
        &self,
        entry: &PerpMatchEntry,
        maker: &OrderRecord,
        selected: OrderMatchSize,
        fees: MatchFees<'_>,
        time: ExchangeTime,
    ) -> Result<PerpMatch, OrderError> {
        let mut result = PerpMatch {
            maker: selected.maker,
            taker_error: selected.taker_error,
            taker_lots: selected.taker_lots,
            fill: None,
        };
        let lots = selected.fill_lots;
        if lots == 0 {
            return Ok(result);
        }
        let order = entry.pending.order;
        let asset = order.asset;
        let price = entry.price.0;
        if !order.crosses
            || order.side == maker.side
            || maker.limit_px != entry.price
            || maker.user == order.user
            || price == 0
            || lots > maker.sz.0
            || lots > selected.taker_lots
            || selected.taker_lots > order.lots
        {
            return Err(InvalidLayout);
        }
        let notional = price
            .checked_mul(lots)
            .filter(|&v| v < i64::MAX as u64)
            .ok_or(InvalidLayout)?;
        let house = &self
            .dex_registry
            .get(Pdi(asset.pdi().0 as usize))
            .map_err(|_| InvalidLayout)?
            .clearinghouse;
        let participant = |user, oid, client_id, builder: Option<&Builder>| FillParticipant {
            user,
            oid,
            client_id,
            builder: builder.cloned(),
            before: house
                .funding
                .accounts
                .get(&user)
                .and_then(|a| a.positions.get(&asset.0))
                .map_or(0, |p| p.size),
        };
        let first = participant(order.user, entry.pending.oid, order.client_id, fees.taker);
        let second = participant(maker.user, maker.oid, maker.cloid, fees.maker);
        let sides = if order.side == Side::Bid {
            [first, second]
        } else {
            [second, first]
        };
        let fill = PerpFill {
            sides,
            asset,
            price,
            lots,
            notional,
            time,
            taker_side: order.side,
        };
        // The native checks always run in index order. On failure the
        // maker's result is inspected first, even when the maker sells.
        let passes = [
            house.fill_margin(&fill, Side::Bid)?,
            house.fill_margin(&fill, Side::Ask)?,
        ];
        if !passes[maker.side.as_u8() as usize] {
            result.maker = MakerStatus::Capacity;
        } else if !passes[order.side.as_u8() as usize] {
            result.taker_error = Some(asset.rejection((1 << 63) | 3));
            result.taker_lots = 0;
        } else {
            result.fill = Some(fill);
        }
        Ok(result)
    }
}
