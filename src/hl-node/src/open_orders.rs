//! Replies to `openOrders` and `frontendOpenOrders` in the layout of node #115.
//!
//! Both come from one collector (`0x2b7c4b0`), so both list trigger orders.
//! They differ in their rows. Evidence is in
//! `research/work-items/RE-012-i3929-open-orders-reply`.

use std::cmp::Reverse;

use serde::Serialize;

use crate::engine::NodeEngine;
use crate::l4_snapshot::{Order, order};

/// A row of `openOrders`, as `0x2f142a0` takes it from the full row and
/// `0x2f143b0` writes it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OpenOrder {
    coin: String,
    side: &'static str,
    limit_px: String,
    sz: String,
    oid: u64,
    timestamp: u64,
    orig_sz: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    reduce_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    cloid: Option<String>,
}

impl From<Order> for OpenOrder {
    fn from(row: Order) -> Self {
        let Order { coin, side, limit_px, sz, oid, timestamp, orig_sz, reduce_only, cloid, .. } = row;
        Self { coin, side, limit_px, sz, oid, timestamp, orig_sz, reduce_only, cloid }
    }
}

/// Orders of `user`, the latest first. State that a row needs and the engine
/// does not store is an error.
fn rows(engine: &NodeEngine, user: &[u8; 20], dex: &str) -> Result<Vec<Order>, String> {
    // The first DEX has no name. No other one exists here.
    if !matches!(dex, "" | "ALL_DEXS") {
        return Err("unknown dex".into());
    }
    if !engine.trigger_orders_for_user(user).is_empty() {
        return Err("local trigger orders do not record their market".into());
    }
    let markets = &engine.perps().markets;
    let mut rows = engine
        .open_orders_for_user(user)
        .into_iter()
        .map(|(asset, resting)| match markets.get(asset as usize) {
            Some(market) => order(market, resting),
            None => Err(format!("the book of asset {asset} has no market name")),
        })
        .collect::<Result<Vec<_>, _>>()?;
    rows.sort_by_key(|row| Reverse((row.timestamp, row.oid)));
    Ok(rows)
}

/// `openOrders` of `webData2`: the first `limit` rows of `frontendOpenOrders`
/// (`0x231d880`; RE-015-i3921-web-data-state-115).
pub(crate) fn latest_json(engine: &NodeEngine, user: &[u8; 20], limit: usize) -> Result<String, String> {
    let mut rows = rows(engine, user, "")?;
    rows.truncate(limit);
    serde_json::to_string(&rows).map_err(|error| error.to_string())
}

/// The JSON array that answers `openOrders`, or `frontendOpenOrders` if `frontend`.
pub fn json(
    engine: &NodeEngine,
    user: &[u8; 20],
    dex: &str,
    frontend: bool,
) -> Result<String, String> {
    let rows = rows(engine, user, dex)?;
    if frontend {
        serde_json::to_string(&rows)
    } else {
        serde_json::to_string(&rows.into_iter().map(OpenOrder::from).collect::<Vec<_>>())
    }
    .map_err(|error| error.to_string())
}
