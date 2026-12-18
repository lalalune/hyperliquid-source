//! Resting orders, running TWAPs and local liquidation oids have to continue
//! after a restart exactly as they do in a node that kept running.

use std::fs;
use std::path::PathBuf;

use exchange::bole_liquidation::SpotPairMeta;
use global_constants::ChainName;
use hl_node::engine::{EngineError, NodeEngine};
use node115_assets::pdi::Side;
use node115_assets::qtys::{NoopOverflowSink, Px, Sz};
use node115_orderbook::matching::{
    Book, BookKind, InsertOrderRequest, InsertOutcome, UnboundedRiskOracle,
};
use node115_orderbook::tif_name_codec::Tif;
use node115_orderbook::twap::{ActiveTwap, TwapSliceExecution};
use node115_orderbook::twap_advance::Moment;

const ASSET: u32 = 7;
const A: [u8; 20] = [1; 20];
const B: [u8; 20] = [2; 20];
const C: [u8; 20] = [3; 20];

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-market-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Self(dir)
    }
    fn open(&self) -> Result<NodeEngine, EngineError> {
        NodeEngine::open_or_restore(ChainName::Testnet, &self.0)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}


fn copy_dir(source: &std::path::Path, destination: &std::path::Path) {
    std::fs::create_dir_all(destination).unwrap();
    for entry in std::fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let target = destination.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn place(
    engine: &mut NodeEngine,
    (oid, user): (u64, [u8; 20]),
    side: Side,
    (px, sz): (u64, u64),
    tif: Tif,
    cloid: Option<[u8; 16]>,
) -> InsertOutcome {
    let request = InsertOrderRequest {
        oid,
        user,
        side,
        limit_px: Px(px),
        sz: Sz(sz),
        tif,
        reduce_only: false,
        timestamp: oid,
        cloid,
        builder: None,
    };
    let mut risk = UnboundedRiskOracle::default();
    engine.books_mut().insert_order(ASSET, request, &mut risk, &mut NoopOverflowSink).unwrap()
}

fn at(seconds: u32) -> Moment {
    Moment::new(700_000, seconds, 0).unwrap()
}

fn twap(id: u64, side: Side) -> ActiveTwap {
    ActiveTwap { twap_id: id, user: C, side, reduce_only: false, randomize: false, tick: 1 }
}

fn liquidation_oid(engine: &mut NodeEngine) -> u64 {
    let pair = SpotPairMeta { spot_id: 0, base_token: 1, quote_token: 0 };
    engine.build_bole_liquidation_order(1, 100, 1.0, A, &[pair], Some(1_000)).unwrap().oid
}

/// Orders out of oid and price order, one of them partly filled.
fn prepare(engine: &mut NodeEngine) {
    *engine.books_mut().entry_or_default(ASSET) = Book::new_with_kind(BookKind::Perp);
    for (oid, user, side, px, sz) in [
        (9, A, Side::Ask, 1_010, 50),
        (4, B, Side::Ask, 1_010, 50),
        (6, A, Side::Ask, 1_005, 30),
        (5, B, Side::Bid, 990, 500),
        (2, A, Side::Bid, 995, 500),
    ] {
        place(engine, (oid, user), side, (px, sz), Tif::Gtc, Some([oid as u8; 16]));
    }
    assert_eq!(place(engine, (10, C), Side::Bid, (1_010, 40), Tif::Ioc, None).fills.len(), 2);
    let mut twaps = engine.twap_engine_mut();
    twaps.add_twap(twap(1, Side::Ask), Sz(1_000), 600.0, at(100));
    // Cancelled and started again: the first queue entry applies once more.
    twaps.add_twap(twap(2, Side::Bid), Sz(900), 600.0, at(50));
    twaps.cancel_twap(C, 2).unwrap();
    twaps.add_twap(twap(2, Side::Bid), Sz(900), 600.0, at(200));
    drop(twaps);
    assert_eq!(liquidation_oid(engine), 1);
}

type Observed = (Vec<InsertOutcome>, Vec<(u64, u32)>, Vec<Option<TwapSliceExecution>>, u64, [u8; 32]);

/// What a user can see of the orders above from here on.
fn resume(engine: &mut NodeEngine) -> Observed {
    let outcomes = vec![
        place(engine, (20, C), Side::Bid, (1_010, 45), Tif::Ioc, None),
        place(engine, (21, A), Side::Ask, (995, 10), Tif::Gtc, None),
    ];
    let mut slices = Vec::new();
    let mut due = Vec::new();
    let mut oid = 100;
    for now in [60, 110, 140] {
        let batch = engine.twap_engine_mut().drain_due(at(now));
        for (user, id) in batch {
            due.push((id, now));
            // The two ledgers are borrowed in turn, so the book is moved out.
            let mut book = std::mem::take(engine.books_mut().get_mut(&ASSET).unwrap());
            slices.push(engine.twap_engine_mut().execute_slice(
                user,
                id,
                oid,
                at(now),
                1_700_000_000_000 + u64::from(now) * 1_000,
                None,
                &mut book,
                &mut UnboundedRiskOracle::default(),
                &mut NoopOverflowSink,
            ));
            *engine.books_mut().get_mut(&ASSET).unwrap() = book;
            oid += 1;
        }
    }
    (outcomes, due, slices, liquidation_oid(engine), engine.abci_state_root())
}

#[test]
fn a_restarted_node_trades_like_one_that_kept_running() {
    let dir = Dir::new("resume");
    let mut running = dir.open().unwrap();
    prepare(&mut running);
    running.persist_checkpoint().unwrap();
    let root = running.abci_state_root();
    let restarted_dir = Dir::new("restarted");
    // Keep the reference engine running. The second engine needs only the
    // committed checkpoint, never a copy of an open RocksDB directory.
    copy_dir(&dir.0.join("checkpoint"), &restarted_dir.0.join("checkpoint"));
    let mut restarted = restarted_dir.open().unwrap();
    assert_eq!(restarted.abci_state_root(), root);
    assert_eq!(restarted.book_bbo(ASSET), (Some(Px(995)), Some(Px(1_010))));
    assert_eq!(restarted.active_twap_count(), 2);

    let (expected, actual) = (resume(&mut running), resume(&mut restarted));
    assert_eq!(actual, expected);
    // Guard against comparing two empty runs.
    let (outcomes, due, slices, oid, _) = expected;
    let makers: Vec<_> = outcomes[0].fills.iter().map(|f| (f.maker_oid, f.sz.0)).collect();
    assert_eq!(makers, [(9, 40), (4, 5)]);
    // Order 1 is due 30 seconds after 100, and order 2 after 200.
    assert_eq!(due, [(2, 60), (1, 110), (1, 140)]);
    assert!(slices.iter().flatten().any(|slice| slice.filled_sz.0 > 0));
    assert_eq!(oid, 2);
}

#[test]
fn each_market_change_moves_the_root_and_undoing_it_moves_it_back() {
    let dir = Dir::new("root");
    let mut engine = dir.open().unwrap();
    engine.books_mut().entry_or_default(ASSET);
    let before = engine.abci_state_root();
    place(&mut engine, (1, A), Side::Bid, (10, 5), Tif::Gtc, None);
    assert_ne!(engine.abci_state_root(), before);
    engine.books_mut().cancel_order(&ASSET, &A, 1, &mut NoopOverflowSink).unwrap();
    assert_eq!(engine.abci_state_root(), before);
    engine.twap_engine_mut().add_twap(twap(1, Side::Bid), Sz(1), 60.0, at(0));
    assert_ne!(engine.abci_state_root(), before);
}

#[test]
fn altered_markets_are_refused() {
    let dir = Dir::new("tamper");
    let mut engine = dir.open().unwrap();
    prepare(&mut engine);
    let path = engine.persist_checkpoint().unwrap().join("ledgers.bin");
    drop(engine);
    let saved = fs::read(&path).unwrap();
    for index in 0..saved.len() {
        for bit in [1, 0x80] {
            let mut altered = saved.clone();
            altered[index] ^= bit;
            fs::write(&path, altered).unwrap();
            assert!(dir.open().is_err(), "byte {index} bit {bit:#x}");
        }
    }
    fs::write(&path, &saved).unwrap();
    assert!(dir.open().is_ok());
}
