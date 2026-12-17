//! Resting and incoming quantities after a match, node #115 at 0x23ed1d7.
//! See RE-010-node115-exchange-perp-fill-size.
use crate::{
    clock::ExchangeTime, orchestrator::Exchange, perp_distribution::SettledPerpFill,
    perp_fill_margin::PerpFill, perp_match_entry::PerpMatchEntry, perp_match_fees::MatchFees,
    perp_match_size::MakerStatus, trading::OrderError, Address,
};
use action_dispatch::accounts::AccountState;
use action_wire::user::orders::Builder;
use node115_assets::{
    qtys::{OverflowSink, Szi},
    PerpAsset, Px, Sz,
};
use node115_orderbook::{
    level_change_record::{self, Input, Record, Route},
    OrderRecord,
};
use std::collections::{BTreeMap, BTreeSet};
use OrderError::InvalidLayout;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MakerOutcome {
    pub user: Address,
    pub oid: u64,
    pub code: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FillSizes {
    pub price: Px,
    pub traded: Sz,
    pub maker_remaining: Sz,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct MatchProgress<U> {
    pub remaining: Sz,
    pub traded: Sz,
    pub last_price: Option<Px>,
    pub changes: Vec<Record>,
    /// 32-byte records at stack +0x170 for perps, +0x140 for spot.
    pub statuses: Vec<MakerOutcome>,
    /// 40-byte records at stack +0x1a0 for perps, +0x170 for spot.
    pub cancellations: Vec<MakerOutcome>,
    pub removals: BTreeMap<Address, Vec<u64>>,
    /// The spot matcher initializes the optional set to absent.
    pub users: U,
}

pub type PerpMatchProgress = MatchProgress<PerpFillUsers>;

/// The two distinct address sets walked at 0x23eef99 and 0x23efa2b.
/// See RE-010-node115-exchange-perp-fill-effects for the insertion paths.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PerpFillUsers {
    pub affected: BTreeSet<Address>,
    pub closed_or_flipped: BTreeSet<Address>,
}

impl PerpFillUsers {
    /// 0x22f6d50 uses the pre-trade positions in bid, ask order.
    /// Both signed additions report overflow independently.
    pub fn record(
        &mut self,
        fill: &PerpFill,
        sink: &mut impl OverflowSink,
    ) -> Result<(), OrderError> {
        let delta = Sz(fill.lots).to_signed().ok_or(InvalidLayout)?;
        for (side, change) in fill.sides.iter().zip([delta, Szi(-delta.0)]) {
            let before = Szi(side.before);
            let after = before.sat_add(change, sink);
            if before.sign_changed_from_nonzero(after) {
                self.closed_or_flipped.insert(side.user);
            }
            self.affected.insert(side.user);
        }
        Ok(())
    }

    /// 0x23eebd3..0x23eec59 adds a resting reduce-only order's owner.
    pub fn record_rest(&mut self, user: Address, reduce_only: bool) {
        if reduce_only {
            self.affected.insert(user);
        }
    }
}

impl PerpMatchProgress {
    pub(crate) fn record_replacement(
        &mut self,
        asset: PerpAsset,
        maker: &OrderRecord,
        new_size: Sz,
    ) {
        self.replace_size((Route::Perpetual, asset.0), maker, new_size);
    }

    /// The size decision may have clipped the incoming order already.
    /// The caller supplies its current remaining quantity, before subtracting this fill.
    pub fn record(
        &mut self,
        asset: PerpAsset,
        maker: &OrderRecord,
        status: MakerStatus,
        sizes: Option<FillSizes>,
        sink: &mut impl OverflowSink,
    ) {
        self.apply_maker((Route::Perpetual, asset.0), maker, status, sizes, sink);
    }
}

impl<U> MatchProgress<U> {
    fn replace_size(&mut self, (route, asset): (Route, u64), maker: &OrderRecord, new_size: Sz) {
        let input = Input {
            old_size: maker.sz.0,
            new_size: new_size.0,
            object_b0: maker.limit_px.0,
            caller_word: asset,
            object_f0: maker.oid,
            identity_f8: maker.user,
            byte_d2: maker.side.as_u8(),
        };
        if let Some(diff) = level_change_record::replacement(input, route) {
            self.changes.push(diff);
        }
    }

    /// Tables 0x5ec79c and 0x5ec7c0 have the same four outcomes.
    pub(crate) fn apply_maker(
        &mut self,
        market: (Route, u64),
        maker: &OrderRecord,
        status: MakerStatus,
        sizes: Option<FillSizes>,
        sink: &mut impl OverflowSink,
    ) {
        let outcome = |code| MakerOutcome {
            user: maker.user,
            oid: maker.oid,
            code,
        };
        if let Some(sizes) = sizes {
            self.replace_size(market, maker, sizes.maker_remaining);
            self.remaining = self.remaining.sat_sub(sizes.traded, sink);
            self.traded = self.traded.sat_add(sizes.traded, sink);
            if sizes.maker_remaining.is_zero() {
                self.statuses.push(outcome(0));
            }
            self.last_price = Some(sizes.price);
        }
        // Both fill and no-fill paths select the maker outcome.
        match status {
            MakerStatus::Capacity => self.statuses.push(outcome(2)),
            MakerStatus::ReduceOnly => self.cancellations.push(outcome(10)),
            MakerStatus::SelfTrade => self.cancellations.push(outcome(9)),
            MakerStatus::Unchanged => return,
        }
        self.removals.entry(maker.user).or_default().push(maker.oid);
    }
}

/// Order-specific settings for the current maker and incoming order.
pub struct MatchContext<'a, A = AccountState> {
    pub accounts: &'a mut A,
    pub mode: u8,
    pub maker: Option<&'a Builder>,
    pub taker: Option<&'a Builder>,
    pub time: ExchangeTime,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PerpMatchStep {
    pub maker: MakerStatus,
    pub taker_error: Option<OrderError>,
    pub fill: Option<(PerpFill, SettledPerpFill)>,
}

impl Exchange {
    /// Process the best opposing order through the maker outcome lists.
    /// The caller consumes pending removals before starting another sweep.
    pub fn match_perp_head(
        &mut self,
        entry: &PerpMatchEntry,
        progress: &mut PerpMatchProgress,
        context: MatchContext<'_, impl crate::perp_retry::MatchAccounts>,
        sink: &mut impl OverflowSink,
    ) -> Result<PerpMatchStep, OrderError> {
        let order = entry.pending.order;
        let asset = order.asset;
        let book = self.perp_books.get(&asset).ok_or(InvalidLayout)?;
        let maker = book
            .best_order(order.side.opposite())
            .ok_or(InvalidLayout)?
            .clone();
        self.match_perp_maker(entry, &maker, progress, context, sink)
    }

    pub(crate) fn match_perp_maker(
        &mut self,
        entry: &PerpMatchEntry,
        maker: &OrderRecord,
        progress: &mut PerpMatchProgress,
        context: MatchContext<'_, impl crate::perp_retry::MatchAccounts>,
        sink: &mut impl OverflowSink,
    ) -> Result<PerpMatchStep, OrderError> {
        let order = entry.pending.order;
        let asset = order.asset;
        let book = self.perp_books.get(&asset).ok_or(InvalidLayout)?;
        if maker.sz.is_zero()
            || book.get_order(maker.oid) != Some(maker)
            || !node115_orderbook::matching::would_cross(
                order.side,
                Px(order.price),
                Some(maker.limit_px),
            )
        {
            return Err(InvalidLayout);
        }
        let decision =
            self.decide_perp_match(asset, maker.user, context.accounts, |ex, accounts| {
                ex.prepare_perp_match(
                    entry,
                    maker,
                    progress.remaining.0,
                    MatchFees {
                        accounts,
                        mode: context.mode,
                        maker: context.maker,
                        taker: context.taker,
                    },
                    context.time,
                )
            })?;
        let fill = if let Some(fill) = decision.fill {
            let settled =
                self.settle_perp_fill(&fill, context.accounts.accounts(), context.mode)?;
            for side in &fill.sides {
                context.accounts.publish(self, asset, side.user)?;
            }
            for &(user, _) in &settled.distribution.payments {
                context.accounts.publish(self, asset, user)?;
            }
            Some((fill, settled))
        } else {
            None
        };
        progress.remaining = Sz(decision.taker_lots);
        let sizes = if let Some((fill, _)) = &fill {
            let traded = Sz(fill.lots);
            let maker_remaining = self
                .perp_books
                .get_mut(&asset)
                .ok_or(InvalidLayout)?
                .record_resting_fill(maker.oid, traded, sink)
                .ok_or(InvalidLayout)?;
            Some(FillSizes {
                price: Px(fill.price),
                traded,
                maker_remaining,
            })
        } else {
            None
        };
        progress.record(asset, maker, decision.maker, sizes, sink);
        if let Some((fill, _)) = &fill {
            progress.users.record(fill, sink)?;
        }
        Ok(PerpMatchStep {
            maker: decision.maker,
            taker_error: decision.taker_error,
            fill,
        })
    }
}
