//! Ordinary spot limits through the first maker or the no-fill reply.
//! RE-010-node115-exchange-spot-placement-events on Linux #115.
use crate::{
    clock::ExchangeTime,
    orchestrator::Exchange,
    perp_order_ids::rejection_status,
    perp_pretrade::limit_tif,
    placement::{Placement, PlacementRequest},
    spot_book_entry::SpotBookOrder,
    spot_rest_risk::SpotMatchEntry,
    spot_status::{SpotOrderKind, SpotOrderView, SpotStatus},
    trading::OrderError,
};
use action_dispatch::accounts::AccountState;
use node115_assets::{OverflowSink, Px, SpotAsset, Sz};
use node115_orderbook::{level_change_record::Record, tif_name_codec::Tif, OrderRecord};

/// Live fields of the 712-byte records written to the deferred vector.
/// The type-three marker contains the signed minimum plus two at +8.
#[derive(Clone, Debug, PartialEq)]
pub enum SpotBookEvent {
    Level(Record),
    Status(SpotStatus),
    StatusEnd,
    /// Empty tag-ten collection and the market index at +0x28.
    EmptyCollection(SpotAsset),
}

#[derive(Clone, Debug, PartialEq)]
pub enum SpotLimitProgress {
    /// The first maker still needs processing. The taker's ID is allocated.
    Crossing { pending: SpotBookOrder, price: Px },
    Finished {
        reply: Result<Placement<SpotAsset>, OrderError>,
        events: Vec<SpotBookEvent>,
    },
}

impl Exchange {
    /// 0x23e88a0. A crossing order returns the pending descriptor.
    /// A no-fill order completes the ordinary status and reply path.
    pub fn start_spot_limit(
        &mut self,
        request: &PlacementRequest<'_, SpotAsset>,
        accounts: &mut AccountState,
        now: ExchangeTime,
        priority_alo: bool,
        sink: &mut impl OverflowSink,
    ) -> Result<SpotLimitProgress, OrderError> {
        if request.builder.is_some() {
            return Err(OrderError::InvalidLayout);
        }
        let row = request.order;
        limit_tif(row.order_type)?;
        let mut events = Vec::new();
        let (reply, code, oid) = match self.enter_spot_limit(request, accounts, now, priority_alo) {
            Ok(SpotMatchEntry::Crossing { pending, price }) => {
                return Ok(SpotLimitProgress::Crossing { pending, price });
            }
            Ok(SpotMatchEntry::Reserved { pending, .. }) => {
                let change = self.append_spot_rest(&pending, pending.order.sz, sink)?;
                events.push(SpotBookEvent::Level(change));
                let oid = pending.order.oid;
                (
                    Ok(Placement {
                        oid,
                        client_id: row.client_id,
                        fills: Vec::new(),
                        check_resting_priority: true,
                    }),
                    0,
                    oid,
                )
            }
            Err(error) => {
                let (oid, code) = self.spot_rejection(error)?;
                (Err(error), code, oid)
            }
        };
        events.push(SpotBookEvent::Status(self.spot_request_status(
            request,
            accounts,
            now,
            oid,
            Sz(row.lots),
            code,
        )?));
        events.push(SpotBookEvent::StatusEnd);
        if reply.is_ok() {
            events.push(SpotBookEvent::EmptyCollection(row.asset));
        }
        Ok(SpotLimitProgress::Finished { reply, events })
    }

    pub(crate) fn spot_rejection(&mut self, error: OrderError) -> Result<(u64, u8), OrderError> {
        let code = rejection_status(error)?;
        // 0x23e9010 reads the current ID, including any increment
        // by the insertion before a cap, price or hold rejection.
        let oid = self.next_order_id;
        self.next_order_id = oid.saturating_add(1);
        Ok((oid, code))
    }

    pub(crate) fn spot_request_status(
        &self,
        request: &PlacementRequest<'_, SpotAsset>,
        accounts: &AccountState,
        now: ExchangeTime,
        oid: u64,
        remaining: Sz,
        code: u8,
    ) -> Result<SpotStatus, OrderError> {
        let row = request.order;
        let tif = limit_tif(row.order_type)?;
        let order = OrderRecord {
            user: request.user,
            oid,
            side: row.side,
            limit_px: Px(row.price),
            sz: remaining,
            orig_sz: Sz(row.lots),
            reduce_only: row.reduce_only,
            timestamp: now.unix_millis(),
            tif: Some(tif),
            cloid: row.client_id,
            builder: None,
            prev: None,
            next: None,
            peer_oid: None,
            parent_oid: None,
            child_oids: Vec::new(),
        };
        let kind = if tif == Tif::FrontendMarket {
            SpotOrderKind::Market
        } else {
            SpotOrderKind::Limit
        };
        let description = self.describe_spot_order(
            accounts,
            SpotOrderView {
                asset: row.asset,
                order: &order,
                tif,
                kind,
                unspecified: false,
            },
        )?;
        Ok(SpotStatus {
            order: description,
            user: request.user,
            time: now,
            code,
        })
    }
}
