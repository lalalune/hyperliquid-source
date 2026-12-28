//! #115 0x2a57250: the previous winners and the auctions in slot order.
use action_dispatch::gossip_bid::Slot;
use action_dispatch::set_referrer::Moment;
use info_api::response::extended::{
    DeployAuctionStatusSnapshot, GossipPriorityAuctionStatusSnapshot, gossip_priority_auction_status_json,
};
use info_api::response::wire_amount;
use node115_abci::state::named_checkpoint_typed::NamedCheckpoint;
use node115_base::bucket_guard::BucketGuard;

use crate::engine::NodeEngine;

pub(super) struct Auction {
    slot: Slot,
    unit: f64,
    start_seconds: u64,
}

pub(super) type Auctions = Result<Option<Vec<Auction>>, &'static str>;

pub(super) fn from_state(state: &NamedCheckpoint) -> Auctions {
    let Some(rows) = &state.priority_tracker.gpa else {
        return Ok(None);
    };
    let tokens = &state.locus.scl.meta.token_infos;
    let mut auctions = Vec::with_capacity(rows.len());
    for row in rows {
        let a = row.auction.0;
        let token = usize::try_from(a.token).map_err(|_| "invalid auction token")?;
        let decimals = tokens.get(token).ok_or("missing auction token")?.spec.wei_decimals.0;
        let bucket_millis = a.bucket_guard.bucket_millis.get();
        let bucket_id = a.bucket_guard.last_bucket;
        let guard = BucketGuard { bucket_millis, last_bucket: bucket_id };
        guard.bucket_start_time(bucket_id).map_err(|_| "auction date out of range")?;
        let slot = Slot {
            paid: a.end_gas_wei,
            bucket_millis,
            bucket_id,
            start_price: a.start_gas_wei,
            token,
            floor: a.min_gas,
            // Offsets +0x40 and +0x45 are cw and pw respectively.
            ip: row.pw.as_ref().map(|ip| ip.0.into()),
        };
        auctions.push(Auction {
            slot,
            unit: (0..decimals).fold(1.0, |unit, _| unit * 10.0),
            start_seconds: guard.bucket_start_millis(bucket_id) / 1000,
        });
    }
    Ok(Some(auctions))
}

pub(crate) fn json(engine: &NodeEngine) -> Result<String, String> {
    let cached = super::named_spot(engine)?;
    let Some(rows) = cached.auctions.as_ref().map_err(|reason| reason.to_string())? else {
        return Ok(gossip_priority_auction_status_json(None));
    };
    // The engine admits no auction writes after a file start, but the
    // exchange clock advances. Recompute 0x3be5790 on each request.
    let (days, seconds, nanos) = crate::sub_accounts::moment(engine.exchange_time_ms())
        .ok_or("invalid auction clock")?.parts();
    let extra = engine.started().ok_or("missing start clock")?.current_ns;
    let now = Moment::new(days, seconds, nanos + extra).ok_or("invalid auction time")?;
    let mut reply = GossipPriorityAuctionStatusSnapshot::default();
    for row in rows {
        let slot = &row.slot;
        let amount = |value: u64| wire_amount(value as f64 / row.unit);
        reply.priority_slots.push(slot.ip);
        reply.auctions.push(DeployAuctionStatusSnapshot {
            start_time_seconds: row.start_seconds,
            duration_seconds: slot.bucket_millis / 1000,
            start_gas: amount(slot.start_price),
            current_gas: slot.quote(Some(now)).ok().map(amount),
            end_gas: slot.paid.map(amount),
        });
    }
    Ok(gossip_priority_auction_status_json(Some(&reply)))
}
