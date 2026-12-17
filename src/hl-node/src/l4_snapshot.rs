//! The file that `compute-l4-snapshots` writes from a local checkpoint.
//!
//! It has the JSON layout of node #115: `[name, book]` pairs in name order. A
//! book is `[bids, asks]`, and each side has its best price first. Evidence is
//! in `research/work-items/RE-012-i3929-l4-snapshot-file`.

use info_api::response::L4SnapshotOptions;
use info_api::save_l4_snapshots::{
    Asset, Book, BookRows, FileFormat, OrderRow, SortedRows, book_rows, collect_books, file_format,
};
use node115_assets::Side;
use node115_orderbook::slab::OrderRecord;
use serde::Serialize;

use crate::engine::NodeEngine;
use crate::perp_ledger::PerpMarket;

/// One resting order, as `0x23db9b0` fills it and `0x25dd560` writes it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Order {
    pub coin: String,
    pub side: &'static str,
    pub limit_px: String,
    pub sz: String,
    pub oid: u64,
    pub timestamp: u64,
    trigger_condition: &'static str,
    is_trigger: bool,
    trigger_px: String,
    children: [(); 0],
    is_position_tpsl: bool,
    pub reduce_only: bool,
    order_type: &'static str,
    pub orig_sz: String,
    tif: Option<&'static str>,
    pub cloid: Option<String>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Row {
    WithUser(String, Order),
    Bare(Order),
}

#[derive(Serialize)]
#[serde(untagged)]
enum Orders {
    WithTriggers { book_orders: [Vec<Row>; 2], untriggered_orders: Vec<Row> },
    Levels([Vec<Row>; 2]),
}

/// `0x44a61d0`: ten decimals, less the trailing zeros after the first one.
fn decimal(value: f64) -> String {
    let mut text = format!("{value:.10}");
    while text.ends_with('0') && !text.ends_with(".0") {
        text.pop();
    }
    if text == "-0.0" { "0.0".into() } else { text }
}

/// `0x2eabb50`
fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold("0x".into(), |text, byte| format!("{text}{byte:02x}"))
}

/// Prices have `6 - sz_decimals` decimals. #115 panics on more than 6.
pub(crate) fn order(market: &PerpMarket, order: &OrderRecord) -> Result<Order, String> {
    const POWERS: [f64; 7] = [1.0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6];
    let unit = POWERS.get(usize::from(market.sz_decimals));
    let unit = unit.ok_or_else(|| format!("{} has more than 6 size decimals", market.name))?;
    // #115 writes the trigger orders among these, which have no link here.
    if !order.child_oids.is_empty() {
        return Err(format!("the children of order {} are not implemented", order.oid));
    }
    Ok(Order {
        coin: market.name.clone(),
        side: if order.side == Side::Bid { "B" } else { "A" },
        limit_px: decimal(order.limit_px.0 as f64 / POWERS[6 - usize::from(market.sz_decimals)]),
        sz: decimal(order.sz.0 as f64 / unit),
        oid: order.oid,
        timestamp: order.timestamp,
        trigger_condition: "N/A",
        is_trigger: false,
        trigger_px: decimal(0.0),
        children: [],
        is_position_tpsl: false,
        reduce_only: order.reduce_only,
        // The only type that the local order path puts in a book.
        order_type: "Limit",
        orig_sz: decimal(order.orig_sz.0 as f64 / unit),
        tif: order.tif.map(|tif| tif.as_str()),
        cloid: order.cloid.map(|id| hex(&id)),
    })
}

fn row(row: OrderRow<[u8; 20], Order>) -> Row {
    match row {
        OrderRow::WithUser(user, order) => Row::WithUser(hex(&user), order),
        OrderRow::Bare(order) => Row::Bare(order),
    }
}

/// Two-space indented JSON. State that the file cannot show is an error.
fn json(engine: &NodeEngine, options: &L4SnapshotOptions) -> Result<String, String> {
    let (markets, books) = (&engine.perps().markets, engine.books());
    let unlisted = |(asset, book): &(&u32, &node115_orderbook::matching::Book)| {
        **asset as usize >= markets.len() && book.total_open_orders() != 0
    };
    if let Some((asset, _)) = books.iter().find(unlisted) {
        return Err(format!("the book of asset {asset} has no market name"));
    }
    if options.include_trigger_orders && engine.active_trigger_count() != 0 {
        return Err("local trigger orders do not record their market".into());
    }
    let mut levels = Vec::new();
    for (asset, market) in (0..).zip(markets) {
        let mut sides = [Vec::new(), Vec::new()];
        for resting in books.get(&asset).map(|book| book.open_orders()).unwrap_or_default() {
            let side = usize::from(resting.side == Side::Ask);
            sides[side].push((resting.user, order(market, resting)?));
        }
        levels.push(sides);
    }
    let rows = |rows: Vec<_>| rows.into_iter().map(row).collect::<Vec<_>>();
    let books = collect_books(None, (0..markets.len()).map(Asset::Perp), |_| None, |asset| {
        let (Asset::Perp(asset) | Asset::Spot(asset)) = asset;
        let book = Book { levels: std::mem::take(&mut levels[asset]), triggers: Vec::new() };
        (markets[asset].name.clone(), book_rows(book, options, |order| order))
    });
    let file: Vec<(String, Orders)> = match books {
        Some(SortedRows::Small(books)) => books.into_iter().collect(),
        Some(SortedRows::Large(books)) => books.into_iter().collect(),
        None => Vec::new(),
    }
    .into_iter()
    .map(|(name, book)| match book {
        BookRows::Levels(levels) => (name, Orders::Levels(levels.map(rows))),
        BookRows::WithTriggers { levels, triggers } => (
            name,
            Orders::WithTriggers {
                book_orders: levels.map(rows),
                untriggered_orders: rows(triggers),
            },
        ),
    })
    .collect();
    serde_json::to_string_pretty(&file).map_err(|e| e.to_string())
}

/// Write the snapshot to `path`. A failure before the write leaves the file alone.
pub fn save(engine: &NodeEngine, options: &L4SnapshotOptions, path: &str) -> Result<(), String> {
    match file_format(path) {
        FileFormat::Discard => Ok(()),
        FileFormat::Rmp => Err("MessagePack output is not implemented".into()),
        FileFormat::Json => {
            let text = json(engine, options)?;
            std::fs::write(path, text).map_err(|e| format!("cannot write {path}: {e}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimals_keep_one_zero_and_lose_the_sign_of_zero() {
        for (value, text) in [
            (0.0, "0.0"),
            (-0.0, "0.0"),
            (100.0, "100.0"),
            (0.1 + 0.2, "0.3"),
            (1e-10, "0.0000000001"),
            (1e-11, "0.0"),
            (-1e-11, "0.0"),
            (20_000.5, "20000.5"),
        ] {
            assert_eq!(decimal(value), text);
        }
    }
}
