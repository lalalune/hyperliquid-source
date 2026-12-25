//! The file that `compute-l4-snapshots` writes from a local checkpoint.
//!
//! It has the JSON layout of node #115: `[name, book]` pairs in name order. A
//! book is `[bids, asks]`, and each side has its best price first. Evidence is
//! in `research/work-items/RE-012-i3929-l4-snapshot-file`; whole files that the
//! target code makes are in `research/work-items/RE-012-i11361-l4-snapshot-replies`.

use std::collections::BTreeMap;
use std::path::Path;

use info_api::response::L4SnapshotOptions;
use info_api::save_l4_snapshots::{
    Asset, Book, BookRows, FileFormat, OrderRow, SortedRows, book_rows, collect_books, file_format,
    name_is_accepted,
};
use node115_assets::Side;
use node115_db::db_home::publish::{Staging, ensure_dirs, execute};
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

/// `includeL4Details` picks the second form (`0x22b7d50`, `0x23f6ec0`).
#[derive(Serialize)]
#[serde(untagged)]
enum View {
    Order(Order),
    #[serde(rename_all = "camelCase")]
    Detailed { db_order: Order, priority_rate: Option<u32> },
}

#[derive(Serialize)]
#[serde(untagged)]
enum Row {
    WithUser(String, View),
    Bare(View),
}

#[derive(Serialize)]
#[serde(untagged)]
enum Orders {
    WithTriggers { book_orders: [Vec<Row>; 2], untriggered_orders: Vec<Row> },
    Levels([Vec<Row>; 2]),
}

/// `0x44a61d0`: ten decimals, less the trailing zeros after the first one.
pub(crate) fn decimal(value: f64) -> String {
    let mut text = format!("{value:.10}");
    while text.ends_with('0') && !text.ends_with(".0") {
        text.pop();
    }
    if text == "-0.0" { "0.0".into() } else { text }
}

/// `0x2eabb50`
pub(crate) fn hex(bytes: &[u8]) -> String {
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

fn row(row: OrderRow<[u8; 20], View>) -> Row {
    match row {
        OrderRow::WithUser(user, order) => Row::WithUser(hex(&user), order),
        OrderRow::Bare(order) => Row::Bare(order),
    }
}

type BookSides = [Vec<([u8; 20], View)>; 2];
type Rows = Vec<(String, Orders)>;

/// Build the ordered `(coin, book)` rows for all markets or a single named market.
/// State that the snapshot cannot represent is an error.
fn build_rows(
    engine: &NodeEngine,
    options: &L4SnapshotOptions,
    details: bool,
    coin: Option<&str>,
) -> Result<Rows, String> {
    let (markets, books) = (&engine.perps().markets, engine.books());
    if coin.is_none() {
        let unlisted = |(asset, book): &(&u32, &node115_orderbook::matching::Book)| {
            **asset as usize >= markets.len() && book.total_open_orders() != 0
        };
        if let Some((asset, _)) = books.iter().find(unlisted) {
            return Err(format!("the book of asset {asset} has no market name"));
        }
    }
    if options.include_trigger_orders && engine.active_trigger_count() != 0 {
        return Err("local trigger orders do not record their market".into());
    }
    let selected: Vec<usize> = match coin {
        Some(name) => {
            let index = markets
                .iter()
                .position(|market| market.name == name)
                .ok_or_else(|| format!("market {name} is not loaded"))?;
            vec![index]
        }
        None => (0..markets.len()).collect(),
    };
    let mut levels: BTreeMap<usize, BookSides> = BTreeMap::new();
    for &asset in &selected {
        let market = &markets[asset];
        let mut sides = [Vec::new(), Vec::new()];
        let asset_u32 = u32::try_from(asset).expect("market index fits in u32");
        let book = books.get(&asset_u32);
        for resting in book.map(|book| book.open_orders()).unwrap_or_default() {
            let side = usize::from(resting.side == Side::Ask);
            let db_order = order(market, resting)?;
            let view = if details {
                let priority_rate = book.and_then(|book| book.order_priority(resting.oid));
                View::Detailed { db_order, priority_rate }
            } else {
                View::Order(db_order)
            };
            sides[side].push((resting.user, view));
        }
        levels.insert(asset, sides);
    }
    let rows = |rows: Vec<_>| rows.into_iter().map(row).collect::<Vec<_>>();
    let books = collect_books(
        coin,
        (0..markets.len()).map(Asset::Perp),
        |name| markets.iter().position(|market| market.name == name).map(Asset::Perp),
        |asset| {
            let (Asset::Perp(asset) | Asset::Spot(asset)) = asset;
            let book = Book {
                levels: levels.remove(&asset).unwrap_or_else(|| [Vec::new(), Vec::new()]),
                triggers: Vec::new(),
            };
            (markets[asset].name.clone(), book_rows(book, options, |order| order))
        },
    );
    Ok(match books {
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
    .collect())
}

/// `0x26a6650`, or `0x26a5890` with the height in front: two-space indented
/// JSON, or MessagePack with every struct as a map for `.rmp`.
pub(crate) fn encode<R: Serialize>(rows: &R, height: Option<u64>, rmp: bool) -> Result<Vec<u8>, String> {
    #[derive(Serialize)]
    #[serde(untagged)]
    enum File<'a, R> {
        AtHeight(u64, &'a R),
        Rows(&'a R),
    }
    let file = height.map_or(File::Rows(rows), |height| File::AtHeight(height, rows));
    if rmp {
        rmp_serde::to_vec_named(&file).map_err(|e| e.to_string())
    } else {
        serde_json::to_vec_pretty(&file).map_err(|e| e.to_string())
    }
}

/// Write the snapshot to `path`. A failure before the write leaves the file alone.
pub fn save(engine: &NodeEngine, options: &L4SnapshotOptions, path: &str) -> Result<(), String> {
    let format = file_format(path);
    if format == FileFormat::Discard {
        return Ok(());
    }
    // State that the file cannot show is an error.
    let rows = build_rows(engine, options, false, None)?;
    write(path, &encode(&rows, None, format == FileFormat::Rmp)?)
}

/// The file of a command, which has no staging directory of its own.
pub(crate) fn write(path: &str, bytes: &[u8]) -> Result<(), String> {
    ensure_dirs(Path::new(path))
        .and_then(|()| std::fs::write(path, bytes))
        .map_err(|e| format!("cannot write {path}: {e}"))
}

/// Write an HTTP `/info` `fileSnapshot` (`l4Snapshots`) file to `path`.
///
/// #115 drops three failures and still answers `null` (`0x22b6cd0`, `0x22b7d50`):
/// a coin of more than 100 bytes, a coin that names no market, and a file that
/// cannot be written. An error here is state that this engine cannot show, found
/// before anything is written.
pub(crate) fn save_http(
    engine: &NodeEngine,
    options: &L4SnapshotOptions,
    details: bool,
    coin: Option<&str>,
    include_height: bool,
    path: &str,
) -> Result<(), String> {
    let known = |name: &str| engine.perps().markets.iter().any(|market| market.name == name);
    if coin.is_some_and(|name| !name_is_accepted(name) || !known(name)) {
        return Ok(());
    }
    let format = file_format(path);
    if format == FileFormat::Discard {
        return Ok(());
    }
    let rows = build_rows(engine, options, details, coin)?;
    let height = include_height.then(|| engine.latest_height());
    let bytes = encode(&rows, height, format == FileFormat::Rmp)?;
    publish(engine, &bytes, path);
    Ok(())
}

/// Missing directories are made (`0x15020f0`) and the file is staged and moved into
/// place (`0x15024a0`). #115 drops the error of either; here it is printed.
pub(crate) fn publish(engine: &NodeEngine, bytes: &[u8], path: &str) {
    let base = engine.db_home().root().to_string_lossy();
    let written = ensure_dirs(Path::new(path)).and_then(|()| {
        Staging::new(base).write_bytes_to_file(bytes, Path::new(path), &mut execute)
    });
    if let Err(error) = written {
        eprintln!("fileSnapshot: {path} was not written: {error}");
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

    #[test]
    fn unknown_coin_and_discard_write_nothing_and_succeed() {
        let dir = std::env::temp_dir().join(format!("hl-l4-unknown-coin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let engine =
            NodeEngine::open_or_restore(global_constants::ChainName::Local, &dir).unwrap();
        let options = L4SnapshotOptions::default();
        // No market is loaded, so "NOPE" is an unknown coin: dropped with no
        // error and no file, like an overlong name in `collect_books`.
        let out = dir.join("snapshot.json");
        save_http(&engine, &options, false, Some("NOPE"), false, out.to_str().unwrap()).unwrap();
        assert!(!out.exists());
        // A discarded path succeeds without building rows, unknown coin or not.
        save_http(&engine, &options, false, Some("NOPE"), false, "/dev/null").unwrap();
        save_http(&engine, &options, false, None, false, "/dev/null").unwrap();
        // The all-markets JSON path still writes.
        save_http(&engine, &options, false, None, false, out.to_str().unwrap()).unwrap();
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "[]");
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
