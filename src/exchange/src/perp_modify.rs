//! Replace a resting perpetual order (`modify` of node #115, `0x555d440` and
//! its twin `0x555f0d0`, perpetual arm).
//!
//! Observed by running `0x555d440` whole in `tools/x86_115.py`
//! (RE-006-i3915-modify-whole-call): the new order is converted first
//! (`0x517a670`), then the old one is looked up in the book of the new order's
//! market (`0x58f9900`), removed with reason 2 (`0x58e2a80`), and the new order
//! is placed through `0x5593810` -> `0x559c760` -> `0x58fc770`. A failed
//! placement leaves the old order removed.
use crate::{
    orchestrator::Exchange,
    perp_order_ids::PerpInsertion,
    perp_pretrade::PerpPretrade,
    perp_remainder::{PerpExecution, PerpExecutionContext},
    perp_rest_risk::{RestCancelError, RestOverflow},
    perp_retry::MatchAccounts,
    placement::PlacementRequest,
    trading::{OrderError, PerpOrder, PreparedType},
    Address,
};
use node115_assets::{OverflowSink, PerpAsset};
use node115_orderbook::OrderRecord;

/// No resting order of the user has this ID (or client ID) in the book of
/// the new order's market.
pub const MODIFY_NOT_FOUND: u16 = 0x3b;
/// The old order differs in side or reduce-only, or the new order's time in
/// force is neither ALO nor GTC.
pub const MODIFY_NOT_ALLOWED: u16 = 0x3c;
/// The placement returned `0xc8`; the old order stays removed.
pub const MODIFY_NOT_PLACED: u16 = 0x3d;

const ALO: u8 = 0;
const GTC: u8 = 2;
/// Status word of a rejected placement (`0x58fc770`).
const MARKET: u16 = 0xc8;

/// The 24-byte key lane: byte 0 selects the client ID (bytes 1..17) or the
/// order ID (word at +8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModifyTarget {
    Oid(u64),
    Client([u8; 16]),
}

#[derive(Clone, Debug, PartialEq)]
pub enum PerpModifyError {
    /// Raised before the lookup: the conversion of the new order failed.
    Order(OrderError),
    NotFound,
    NotAllowed,
    /// The old order was removed, then the placement failed with `0xc8`.
    /// The payload is the placement's error.
    NotPlaced(OrderError),
    /// The placement failed with another status after the removal.
    Placement(OrderError),
    /// The removal of a found order failed. Not reached by #115 state.
    Cancel(RestCancelError),
    /// Linked orders, builder fees and trigger orders are not reconstructed.
    Unsupported(&'static str),
}

impl PerpModifyError {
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
pub struct PerpModified {
    /// The removed order. `None` when `always` placed without one.
    pub removed: Option<OrderRecord>,
    pub execution: PerpExecution,
}

impl Exchange {
    /// The old order that a modification replaces, and the time in force of
    /// the new order (`0x58f9900`). `Ok(None)`: no old order, and `always`
    /// places the new one without a removal.
    pub fn perp_modify_target(
        &self,
        user: &Address,
        target: ModifyTarget,
        order: &mut PerpOrder,
        always: bool,
    ) -> Result<Option<u64>, PerpModifyError> {
        if matches!(order.order_type, PreparedType::Trigger { .. }) {
            return Err(PerpModifyError::Unsupported(
                "trigger orders are not implemented",
            ));
        }
        let book = self.perp_books.get(&order.asset);
        let old = book.and_then(|book| match target {
            ModifyTarget::Oid(oid) => book.get_order(oid).filter(|o| o.user == *user),
            ModifyTarget::Client(cloid) => book.get_order_by_cloid(user, cloid),
        });
        let Some(old) = old else {
            return if always {
                Ok(None)
            } else {
                Err(PerpModifyError::NotFound)
            };
        };
        if old.parent_oid.is_some() || old.peer_oid.is_some() || !old.child_oids.is_empty() {
            return Err(PerpModifyError::Unsupported(
                "modifying a linked order is not implemented",
            ));
        }
        if old.builder.is_some() {
            return Err(PerpModifyError::Unsupported(
                "builder fees on orders are not implemented",
            ));
        }
        if old.side != order.side || old.reduce_only != order.reduce_only {
            return Err(PerpModifyError::NotAllowed);
        }
        if !always {
            // ALO stays ALO and GTC becomes ALO; IOC and both market kinds
            // are refused. With `always` the time in force is kept.
            order.order_type = match order.order_type {
                PreparedType::Limit(ALO | GTC) => PreparedType::Limit(ALO),
                PreparedType::Limit(_) => return Err(PerpModifyError::NotAllowed),
                PreparedType::Trigger { .. } => unreachable!(),
            };
        }
        Ok(Some(old.oid))
    }

    /// `modify` of one resting perpetual order: convert the 56-byte row,
    /// find and check the old order, remove it, place the new one with a
    /// priority bid of 0.
    pub fn modify_perp_limit(
        &mut self,
        target: ModifyTarget,
        row: &[u8; 56],
        always: bool,
        inputs: PerpPretrade<'_>,
        execution: PerpExecutionContext<'_, impl MatchAccounts>,
        sink: &mut impl OverflowSink,
        mut report: impl FnMut(RestOverflow),
    ) -> Result<PerpModified, PerpModifyError> {
        let user = inputs.context.user;
        let mut order = self
            .prepare_perp_order(row, inputs.context)
            .map_err(PerpModifyError::Order)?;
        if matches!(order.order_type, PreparedType::Trigger { .. }) {
            return Err(PerpModifyError::Unsupported(
                "trigger orders are not implemented",
            ));
        }
        let old = self.perp_modify_target(&user, target, &mut order, always)?;
        let asset: PerpAsset = order.asset;
        let removed = match old {
            Some(oid) => Some(
                self.cancel_perp_rest(asset, &user, oid, sink, &mut report)
                    .map_err(PerpModifyError::Cancel)?,
            ),
            None => None,
        };
        let request = PlacementRequest {
            index: 0,
            user,
            order: &order,
            builder: None,
            bid: 0,
        };
        let placed = self.execute_perp_limit(&request, inputs, execution, sink, report);
        let error = match placed {
            Ok(PerpInsertion::Ready(execution)) => return Ok(PerpModified { removed, execution }),
            Ok(PerpInsertion::Rejected { error, .. }) | Err(error) => error,
        };
        Err(if error.status() == Some(MARKET) {
            PerpModifyError::NotPlaced(error)
        } else {
            PerpModifyError::Placement(error)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        clock::ExchangeTime,
        orchestrator::PerpDexClearinghouse,
        trading::{OrderContext, OrderRisk},
    };
    use action_dispatch::accounts::AccountState;
    use dex_registry::schema::DexMetadata;
    use node115_assets::{NoopOverflowSink, Pdi, PerpAssetMeta, PerpMeta, Px, Side, Sz};
    use node115_orderbook::{tif_name_codec::Tif, InsertOrderRequest, UnboundedRiskOracle};

    fn trigger_row(price: u64, lots: u64) -> [u8; 56] {
        let mut row = [0u8; 56];
        row[0..8].copy_from_slice(&(price * 10_000).to_le_bytes());
        row[8] = 0; // limit trigger
        row[9] = 0; // trigger kind (not 2 = limit)
        row[16..24].copy_from_slice(&(price * 10_000).to_le_bytes());
        row[24..32].copy_from_slice(&(lots * 1_000_000).to_le_bytes());
        row[32..36].copy_from_slice(&0u32.to_le_bytes());
        row[53] = 1; // is_buy = true -> Side::Bid
        row
    }

    #[test]
    fn modify_always_with_trigger_order_rejects_without_cancelling_resting_order() {
        let asset = PerpAsset(0);
        let user = [0x11; 20];
        let mut ex = Exchange::new();
        let house = PerpDexClearinghouse {
            perp_meta: PerpMeta::new(
                Pdi(0),
                vec![PerpAssetMeta {
                    name: "ABC".into(),
                    sz_decimals: 2,
                    max_leverage: 25,
                }],
            ),
            oracle_prices: vec![50_000],
            ..Default::default()
        };
        ex.dex_registry
            .register_main(
                DexMetadata::Main {
                    asset_to_recent_oi: vec![],
                    override_max_oi_per_second: vec![],
                    reset_recent_oi_bucket_guard: Default::default(),
                    assets_at_open_interest_cap: Default::default(),
                },
                house,
            )
            .unwrap();
        ex.perp_books
            .entry_or_default(asset)
            .insert_order(
                InsertOrderRequest {
                    oid: 100,
                    user,
                    side: Side::Bid,
                    limit_px: Px(50_000),
                    sz: Sz(10),
                    tif: Tif::Gtc,
                    reduce_only: false,
                    timestamp: 0,
                    cloid: None,
                    builder: None,
                },
                &mut UnboundedRiskOracle::default(),
                &mut NoopOverflowSink,
            )
            .unwrap();

        let now = ExchangeTime::from_words([0xf6401a, 25, 0]).unwrap();
        let context = OrderContext {
            user,
            markets: [(
                asset,
                OrderRisk {
                    first_tier_leverage: Some(25),
                    account_gate: None,
                },
            )]
            .into(),
            band: 0.25,
            account_mode: 0,
            now,
            activation_time: now,
            counter: 1,
            activation_counter: 1,
            base_counter: 1,
        };
        let row = trigger_row(50_000, 10);
        let mut accounts = AccountState::default();
        let builders = Default::default();
        let inputs = PerpPretrade {
            context: &context,
            priority_alo: false,
            risk_flag: false,
        };
        let execution = PerpExecutionContext {
            accounts: &mut accounts,
            mode: 0,
            maker_builders: &builders,
        };

        let err = ex
            .modify_perp_limit(
                ModifyTarget::Oid(100),
                &row,
                true,
                inputs,
                execution,
                &mut NoopOverflowSink,
                |_| {},
            )
            .unwrap_err();
        assert_eq!(
            err,
            PerpModifyError::Unsupported("trigger orders are not implemented")
        );
        assert!(
            ex.perp_books.get(&asset).unwrap().get_order(100).is_some(),
            "resting order must remain on the book when trigger modify is rejected"
        );
    }
}
