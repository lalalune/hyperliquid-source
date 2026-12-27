//! Resting and incoming quantities after a match, node #115 at 0x23ed1d7.
//! See RE-010-node115-exchange-perp-fill-size.
use crate::{
    clock::ExchangeTime, orchestrator::Exchange, perp_distribution::SettledPerpFill,
    perp_fill_margin::PerpFill, perp_match_entry::PerpMatchEntry, perp_match_fees::MatchFees,
    perp_match_size::MakerStatus, trading::OrderError, Address,
};
use action_dispatch::accounts::AccountState;
use action_wire::user::orders::{Builder, BuilderShare};
use node115_assets::{
    qtys::{OverflowSink, Szi},
    PerpAsset, Px, Sz,
};
use node115_orderbook::{
    level_change_record::{self, Input, Record, Route},
    slab::OrderBuilder, OrderRecord,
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
    /// Explicit spot inputs. Perpetual matching reads the two live orders.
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

/// The builder of a stored order, as a request carries it.
pub fn fill_builder(record: &OrderBuilder) -> Builder {
    Builder {
        builder: record.recipient,
        fee: record.fee,
        shares: record
            .shares
            .iter()
            .map(|&(builder, share)| BuilderShare { builder, share })
            .collect(),
    }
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
        // 0x23f5664 and 0x23f5752 test separate presence markers, including
        // on retries. The slot and the incoming order own their respective terms.
        let maker_builder = maker.builder.as_ref().map(fill_builder);
        let taker_builder = entry.pending.builder.as_ref().map(fill_builder);
        let decision =
            self.decide_perp_match(asset, maker.user, context.accounts, |ex, accounts| {
                ex.prepare_perp_match(
                    entry,
                    maker,
                    progress.remaining.0,
                    MatchFees {
                        accounts,
                        mode: context.mode,
                        maker: maker_builder.as_ref(),
                        taker: taker_builder.as_ref(),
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

/// Return both users in bid, ask order and accumulate owners whose position
/// closed or reversed. Only tag 1 supplies a pre-fill position. With neither
/// tag present the target returns the users without inspecting the size.
pub fn record_fill_users(
    sides: [(Address, Option<Szi>); 2],
    lots: Sz,
    closed_or_flipped: &mut BTreeSet<Address>,
    sink: &mut impl OverflowSink,
) -> Result<[Address; 2], OrderError> {
    for (index, (user, position)) in sides.iter().enumerate() {
        if let Some(before) = position {
            let size = lots.to_signed().ok_or(OrderError::InvalidLayout)?;
            let delta = if index == 0 { size } else { Szi(-size.0) };
            if before.sign_changed_from_nonzero(before.sat_add(delta, sink)) {
                closed_or_flipped.insert(*user);
            }
        }
    }
    Ok(sides.map(|(user, _)| user))
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_assets::{OverflowKind, RecordingOverflowSink};

    const BID: Address = [2; 20];
    const ASK: Address = [1; 20];

    #[test]
    fn returns_both_users_but_only_accumulates_closes_and_reversals() {
        let mut sink = RecordingOverflowSink::default();
        let mut owners = BTreeSet::new();
        for (bid, ask, expected) in [
            (0, 0, vec![]),
            (-6, 6, vec![]),
            (-5, 6, vec![BID]),
            (-6, 4, vec![ASK]),
            (-4, 5, vec![ASK, BID]),
        ] {
            owners.clear();
            let sides = [(BID, Some(Szi(bid))), (ASK, Some(Szi(ask)))];
            let users = record_fill_users(sides, Sz(5), &mut owners, &mut sink).unwrap();
            assert_eq!(users, [BID, ASK]);
            assert_eq!(owners, BTreeSet::from_iter(expected));
        }
        assert!(sink.events.is_empty());
    }

    #[test]
    fn each_present_side_checks_size_before_applying_it() {
        let mut sink = RecordingOverflowSink::default();
        let mut owners = BTreeSet::from([ASK]);
        let invalid = Sz(1 << 63);
        for sides in [
            [(BID, Some(Szi(-1))), (ASK, None)],
            [(BID, None), (ASK, Some(Szi(1)))],
        ] {
            assert_eq!(
                record_fill_users(sides, invalid, &mut owners, &mut sink),
                Err(OrderError::InvalidLayout)
            );
        }
        let absent = [(BID, None), (ASK, None)];
        assert_eq!(
            record_fill_users(absent, invalid, &mut owners, &mut sink),
            Ok([BID, ASK])
        );
        assert_eq!(owners, BTreeSet::from([ASK]));
        assert!(sink.events.is_empty());
    }

    #[test]
    fn skipping_the_bid_preserves_ask_direction_and_prior_membership() {
        let mut owners = BTreeSet::from([BID]);
        let sides = [(BID, None), (ASK, Some(Szi(1)))];
        for _ in 0..2 {
            record_fill_users(
                sides,
                Sz(1),
                &mut owners,
                &mut RecordingOverflowSink::default(),
            )
            .unwrap();
            assert_eq!(owners, BTreeSet::from([BID, ASK]));
        }
    }

    #[test]
    fn saturation_reports_twice_without_spurious_reversal() {
        let mut sink = RecordingOverflowSink::default();
        let mut owners = BTreeSet::new();
        let sides = [(BID, Some(Szi(i64::MAX))), (ASK, Some(Szi(i64::MIN)))];
        record_fill_users(sides, Sz(i64::MAX as u64), &mut owners, &mut sink).unwrap();
        assert_eq!(sink.events, [OverflowKind::SignedAdd; 2]);
        assert!(owners.is_empty());
    }
}
