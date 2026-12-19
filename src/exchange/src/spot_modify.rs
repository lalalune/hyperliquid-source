//! Replace a resting spot order (`modify` of node #115, `0x555d440`, spot
//! arm Y).
//!
//! Observed by running `0x555d440` whole in `tools/x86_115.py`
//! (RE-006-i3915-spot-modify-whole-call): an asset in `10000..110000`
//! (`0x46aac00`) selects arm Y. The new order is converted first (`0x517af50`,
//! with the checks of `0x5af1960` and the band of `0x3c0f840`), then the old
//! one is looked up in the pair's book (`0x58f9270`), removed with reason 2
//! (`0x58e1f40`), and the new order is placed through `0x5af0be0` ->
//! `0x5591ce0` -> `0x5af3990` -> `0x58fe4d0`, whose journal is settled
//! (`0x593cad0`: fee credits and entry notionals). A failed placement leaves
//! the old order removed.
use crate::{
    orchestrator::Exchange,
    perp_modify::{ModifyTarget, MODIFY_NOT_ALLOWED, MODIFY_NOT_FOUND, MODIFY_NOT_PLACED},
    placement::PlacementRequest,
    spot_fill_events::SpotPlacement,
    spot_orders::SpotOrder,
    spot_preprocess::SpotCancellation,
    spot_remainder::SpotExecutionContext,
    trading::{OrderContext, OrderError, PreparedType},
    Address,
};
use action_dispatch::accounts::AccountState;
use node115_assets::OverflowSink;
use std::collections::BTreeMap;

const ALO: u8 = 0;
const GTC: u8 = 2;
/// Status word of a rejected placement.
const MARKET: u16 = 0xc8;
/// Removal reason passed in R9D at `0x555e669`.
const REPLACED: u8 = 2;

#[derive(Clone, Debug, PartialEq)]
pub enum SpotModifyError {
    /// Raised before the lookup: the conversion of the new order failed.
    Order(OrderError),
    NotFound,
    NotAllowed,
    /// The old order was removed, then the placement failed with `0xc8`.
    NotPlaced(OrderError),
    /// The placement or the settlement failed otherwise after the removal.
    Placement(OrderError),
    /// The removal of a found order failed. Not reached by #115 state.
    Cancel(OrderError),
    /// Linked orders, builder fees and trigger orders are not reconstructed.
    Unsupported(&'static str),
}

impl SpotModifyError {
    /// The status word of the 0x70-byte result.
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Order(e) | Self::Placement(e) => e.status(),
            Self::NotFound => Some(MODIFY_NOT_FOUND),
            Self::NotAllowed => Some(MODIFY_NOT_ALLOWED),
            Self::NotPlaced(_) => Some(MODIFY_NOT_PLACED),
            Self::Cancel(_) | Self::Unsupported(_) => None,
        }
    }
}

#[derive(Debug)]
pub struct SpotModified {
    /// ID of the removed order. `None` when `always` placed without one.
    pub removed: Option<u64>,
    pub placement: SpotPlacement,
}

impl Exchange {
    /// The old order that a modification replaces (`0x58f9270`), with the
    /// rules of the perpetual arm: owner, side and reduce-only must match;
    /// without `always` GTC becomes ALO and IOC or market kinds are refused.
    pub fn spot_modify_target(
        &self,
        user: &Address,
        target: ModifyTarget,
        order: &mut SpotOrder,
        always: bool,
    ) -> Result<Option<u64>, SpotModifyError> {
        if matches!(order.order_type, PreparedType::Trigger { .. }) {
            return Err(SpotModifyError::Unsupported(
                "trigger orders are not implemented",
            ));
        }
        let book = self.spot_orders.books.get(&order.asset);
        let old = book.and_then(|book| match target {
            ModifyTarget::Oid(oid) => book.get_order(oid).filter(|o| o.user == *user),
            ModifyTarget::Client(cloid) => book.get_order_by_cloid(user, cloid),
        });
        let Some(old) = old else {
            return if always {
                Ok(None)
            } else {
                Err(SpotModifyError::NotFound)
            };
        };
        if old.parent_oid.is_some() || old.peer_oid.is_some() || !old.child_oids.is_empty() {
            return Err(SpotModifyError::Unsupported(
                "modifying a linked order is not implemented",
            ));
        }
        if old.builder.is_some() {
            return Err(SpotModifyError::Unsupported(
                "builder fees on orders are not implemented",
            ));
        }
        if old.side != order.side || old.reduce_only != order.reduce_only {
            return Err(SpotModifyError::NotAllowed);
        }
        if !always {
            order.order_type = match order.order_type {
                PreparedType::Limit(ALO | GTC) => PreparedType::Limit(ALO),
                PreparedType::Limit(_) => return Err(SpotModifyError::NotAllowed),
                PreparedType::Trigger { .. } => unreachable!(),
            };
        }
        Ok(Some(old.oid))
    }

    /// `modify` of one resting spot order: convert the 56-byte row, find and
    /// check the old order, remove it with reason 2, place the new one with a
    /// priority bid of 0 and settle its journal.
    pub fn modify_spot_limit(
        &mut self,
        target: ModifyTarget,
        row: &[u8; 56],
        always: bool,
        context: &OrderContext,
        accounts: &mut AccountState,
        sink: &mut impl OverflowSink,
    ) -> Result<SpotModified, SpotModifyError> {
        let user = context.user;
        let mut order = self
            .prepare_spot_order(row, context, accounts)
            .map_err(SpotModifyError::Order)?;
        if matches!(order.order_type, PreparedType::Trigger { .. }) {
            return Err(SpotModifyError::Unsupported(
                "trigger orders are not implemented",
            ));
        }
        let old = self.spot_modify_target(&user, target, &mut order, always)?;
        if let Some(oid) = old {
            let request = SpotCancellation {
                asset: order.asset,
                user,
                oid,
                code: REPLACED,
            };
            self.cancel_spot_order(accounts, request, context.now, sink)
                .map_err(SpotModifyError::Cancel)?;
        }
        let request = PlacementRequest {
            index: 0,
            user,
            order: &order,
            builder: None,
            bid: 0,
        };
        let builders = BTreeMap::new();
        let mut placement = self
            .place_spot_limit(
                &request,
                context,
                SpotExecutionContext {
                    accounts,
                    mode: 0,
                    maker_builders: &builders,
                },
                false,
                sink,
            )
            .map_err(SpotModifyError::Placement)?;
        self.settle_spot_events(accounts, &mut placement, 0, sink)
            .map_err(SpotModifyError::Placement)?;
        match placement.reply {
            Ok(_) => Ok(SpotModified {
                removed: old,
                placement,
            }),
            Err(error) if error.status() == Some(MARKET) => Err(SpotModifyError::NotPlaced(error)),
            Err(error) => Err(SpotModifyError::Placement(error)),
        }
    }
}
