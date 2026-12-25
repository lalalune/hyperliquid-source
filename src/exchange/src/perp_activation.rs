//! Activation of a stored perpetual trigger order: the book function
//! 0x58f1c20 of node #115, run whole in tools/x86_115.py
//! (RE-006-i3915-trigger-activation). Its caller 0x5593ec0 chooses the
//! order; that choice (0x54d57b0) is not modelled here.
//!
//! 0x58f1c20 looks the owner up in the book's user states (+0xe8, a miss
//! answers 2^63+2) and the order ID in the owner's stored orders (a miss
//! answers 2^63+3). For a fixed trigger (stored tag 2) it derives the
//! slippage price `m` from the trigger price as `market_bound` does
//! (0x58f284b..0x58f296b: x0.9 for a sell or x1.1 for a buy, `f64::round`
//! 0x63efe40, the tick 0x5a01110, and one tick up for a sell), reads the
//! best opposite price `o` (0x50eb690) and checks `min(o, m)` for a buy or
//! `max(o, m)` for a sell (`m` alone with no opposite side) with 0x4488e00.
//! A refusal (2^63+1) changes nothing. Otherwise the stored order is
//! consumed (status code 3) and inserted by the engine 0x5901dd0 under its
//! own order ID, as a GTC order at its limit price (limit trigger) or at
//! `m` (market trigger), timestamped now.
use crate::{
    orchestrator::Exchange,
    perp_match_entry::PerpMatchEntry,
    perp_order_ids::{rejection_status, PerpBookOrder},
    perp_pretrade::{check_minimum, PerpPretrade, PerpRiskOrder},
    perp_remainder::{PerpDisposition, PerpExecution, PerpExecutionContext},
    perp_removal::PerpRemoval,
    perp_rest_risk::RestOverflow,
    perp_status::PerpOrderStatus,
    perp_stored_status::{PerpStoredStatus, PerpTriggerRule},
    placement_accounts::AccountMarket,
    trading::{market_bound, valid_tick, OrderError},
    Address,
};
use node115_assets::{qtys::OverflowSink, PerpAsset, Px, Side, Sz};
use node115_orderbook::{
    mid_market_order_builder::tick_size, tif_name_codec::Tif, would_cross, Tpsl, TriggerCondition,
};

/// Outcome of one activation, in the order of the result tags of 0x58f1c20.
#[derive(Debug, PartialEq)]
pub enum PerpActivation {
    /// Tag below 2^63: the order went through the engine. `closed` is the
    /// stored order's status (code 3), pushed before any other record.
    Executed {
        closed: PerpStoredStatus,
        execution: PerpExecution,
    },
    /// 2^63: the engine refused the order after it was consumed. `closed`
    /// (code 3) comes first, then the makers the order unlinked, then
    /// `rejection`: the stored description with the rejection status.
    Rejected {
        error: OrderError,
        closed: PerpStoredStatus,
        removals: Vec<PerpRemoval>,
        statuses: Vec<PerpOrderStatus>,
        rejection: PerpStoredStatus,
    },
    /// 2^63+1: 0x4488e00 refused the checked price. `opposite` selects the
    /// text: "opp" when the best opposite price was checked and differs
    /// from `m`, otherwise "limit" (0x58f29b3..0x58f29c4).
    PriceRefused {
        price: Px,
        opposite: bool,
        oid: u64,
        side: Side,
    },
    /// 2^63+2: the owner has no user state in the book.
    MissingOwner,
    /// 2^63+3: no stored order `oid` of this owner.
    MissingOrder,
}

impl Exchange {
    /// Activate the stored order `oid` of `user` in the market `asset`.
    /// Linked orders are not modelled and return `InvalidLayout` without
    /// changing anything.
    pub fn activate_perp_stored(
        &mut self,
        asset: PerpAsset,
        user: Address,
        oid: u64,
        inputs: PerpPretrade<'_>,
        mut execution: PerpExecutionContext<'_, impl crate::perp_retry::MatchAccounts>,
        sink: &mut impl OverflowSink,
        mut report: impl FnMut(RestOverflow),
    ) -> Result<PerpActivation, OrderError> {
        let context = inputs.context;
        if !self.perp_books.get(&asset).is_some_and(|b| b.has_owner(&user)) {
            return Ok(PerpActivation::MissingOwner);
        }
        let Some(stored) = self.perp_stored_order(asset, &user, oid) else {
            return Ok(PerpActivation::MissingOrder);
        };
        // A trailing order (0x58f20e2..0x58f23b1) goes on as a market
        // trigger at the price its retracement gives from the current best
        // (RE-006-i3915-trailing-activation). Zero best (still waiting), a
        // sell amount not below best and a buy carry answer 2^63+3.
        let (condition, unspecified, description) = match stored.rule {
            PerpTriggerRule::Fixed {
                condition,
                unspecified,
            } => (condition, unspecified, condition.description()),
            PerpTriggerRule::Trailing {
                retracement,
                best,
                description,
                ..
            } => {
                let trigger = retracement.trigger_price(stored.order.side, best);
                if best.0 == 0 || trigger.0 == 0 {
                    return Ok(PerpActivation::MissingOrder);
                }
                // Only `is_market` and the price are read below; the kind is
                // the stored description.
                let condition = TriggerCondition {
                    is_market: true,
                    trigger_px: trigger,
                    tpsl: Tpsl::Sl,
                };
                (condition, false, description)
            }
        };
        if stored.parent_oid.is_some() || stored.peer_oid.is_some() || !stored.child_oids.is_empty() {
            return Err(OrderError::InvalidLayout);
        }
        let order = stored.order.clone();
        let side = order.side;
        let decimals = self
            .perp_order_meta(asset)?
            .sz_decimals(asset)
            .map_err(OrderError::Metadata)?;
        let slippage = market_bound(condition.trigger_px.0, side, |rounded| {
            tick_size(rounded, decimals).expect("validated decimals")
        });
        let (bid, ask) = self.perp_books.bbo(&asset);
        let opposite = match side {
            Side::Bid => ask,
            Side::Ask => bid,
        };
        let best = opposite.map_or(slippage, |p| p.0);
        let take_best = match side {
            Side::Bid => best < slippage,
            Side::Ask => best >= slippage,
        };
        let checked = if take_best { best } else { slippage };
        if !self.perp_price_allowed(asset, side, Px(checked), context)? {
            return Ok(PerpActivation::PriceRefused {
                price: Px(checked),
                opposite: take_best && best != slippage,
                oid,
                side,
            });
        }

        // Consume the stored order: its count and client-ID entry go; the
        // engine tracks the ID again if the order rests.
        let removal = self
            .remove_perp_stored(asset, &user, oid, 3)?
            .ok_or(OrderError::InvalidLayout)?;
        let meta = self.perp_order_meta(asset)?;
        let closed = removal.describe(meta, asset, context.now)?;
        let reject = |error: OrderError, removals, statuses| {
            let mut rejection = closed.clone();
            // 0x58f3664 reads the status from a table of its own (0x93867f).
            // It differs from the placement's (0x93869a) for lack of margin
            // (reasons 3 and 4), where it has the codes of a cancel.
            rejection.status = match rejection_status(error)? {
                status @ 19..=20 => status - 14,
                status => status,
            };
            Ok(PerpActivation::Rejected {
                error,
                closed: closed.clone(),
                removals,
                statuses,
                rejection,
            })
        };

        // A reduce-only order must close part of the position; an
        // unspecified size takes the whole position.
        let position = self
            .dex_registry
            .get(dex_registry::registry::Pdi(asset.pdi().0 as usize))
            .map_err(|_| OrderError::InvalidLayout)?
            .clearinghouse
            .funding
            .accounts
            .get(&user)
            .and_then(|a| a.positions.get(&asset.0))
            .map_or(0, |p| p.size);
        let closing = match side {
            Side::Bid => position < 0,
            Side::Ask => position > 0,
        };
        let lots = if order.reduce_only {
            if !closing {
                return reject(asset.rejection((1 << 63) | 5), vec![], vec![]);
            }
            let size = position.unsigned_abs();
            if unspecified {
                size
            } else {
                order.sz.0.min(size)
            }
        } else {
            order.sz.0
        };
        let price = if condition.is_market {
            slippage
        } else {
            order.limit_px.0
        };
        // The engine's own price test (0x5901dd0 at 0x590264b and 0x59026f9,
        // after its reduce-only test): above 10^15 or off the tick is reason
        // 0. Only a trailing trigger near 2^64 reaches it here (`px_carry`).
        if !valid_tick(price, decimals) {
            return reject(asset.rejection(1 << 63), vec![], vec![]);
        }
        let crosses = would_cross(side, Px(price), opposite);
        // The $10 minimum (0x5902858..0x59029e9) applies to an activated order
        // as to a placed one. Only a reduce-only full close is exempt: a
        // market trigger is not (RE-006-i3915-activation-minimum).
        let full_close = order.reduce_only && lots == position.unsigned_abs();
        if !full_close {
            let matched = opposite.filter(|_| crosses);
            if let Err(error) = check_minimum(asset, &user, lots, Px(price), matched) {
                return reject(error, vec![], vec![]);
            }
        }
        let pending = PerpBookOrder {
            oid,
            order: PerpRiskOrder {
                asset,
                user,
                lots,
                price,
                side,
                immediate: false,
                crosses,
                risk_flag: inputs.risk_flag,
                reduce_only: order.reduce_only,
                tif: Tif::Gtc,
                timestamp: context.now.unix_millis(),
                client_id: order.cloid,
                bid: 0,
            },
            // Both sides of a fill pay from the orders themselves, so the
            // engine charges the stored order's builder
            // (RE-006-i3915-builder-orders).
            builder: order.builder.clone(),
        };
        let mut entry = PerpMatchEntry {
            pending,
            price: Px(price),
            requested_lots: if unspecified { lots } else { order.sz.0 },
        };
        if crosses {
            entry.price = opposite.ok_or(OrderError::InvalidLayout)?;
            if !self.perp_price_allowed(asset, side, entry.price, context)? {
                return reject(asset.rejection((1 << 63) | 19), vec![], vec![]);
            }
        } else {
            match self.perp_remainder_entry(entry, Sz(lots), false, context) {
                Ok(next) => entry = next.ok_or(OrderError::InvalidLayout)?,
                Err(error @ OrderError::Market { .. }) => return reject(error, vec![], vec![]),
                Err(error) => return Err(error),
            }
        }
        let mut unlinked = None;
        let size = if unspecified { 0 } else { order.sz.0 };
        let mut execution = match self.run_perp_entry(
            entry,
            size,
            None,
            context,
            &mut execution,
            sink,
            &mut report,
            &mut unlinked,
        ) {
            Ok(done) => done,
            Err(error @ OrderError::Market { .. }) => {
                let (removals, statuses) = unlinked.unwrap_or_default();
                return reject(error, removals, statuses);
            }
            Err(error) => return Err(error),
        };
        // The activated order keeps its trigger description in the book and
        // in its own closing status.
        match execution.disposition {
            PerpDisposition::Resting(_) => {
                self.open_orders.perp_triggered.insert((asset, oid), description);
                if description == node115_orderbook::OrderDescription::TrailingStopMarket {
                    self.open_orders.perp_trailing.hold(user);
                }
            }
            PerpDisposition::Closed { .. } => {
                let own = execution
                    .statuses
                    .iter_mut()
                    .find(|s| s.oid == oid)
                    .ok_or(OrderError::InvalidLayout)?;
                own.description = description;
            }
        }
        Ok(PerpActivation::Executed { closed, execution })
    }
}
