//! Level-map keys of a book half against node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
//!
//! The vectors come from `research/work-items/RE-006-node115-level-key-sign/emulate.py`,
//! which interprets #115 code offline with `tools/x86_115.py`:
//! - `insert`: 0x5911890 computes the key from the order price (+0xb0) and side byte (+0xd2);
//! - `best`: 0x22f6600 returns the magnitude of the first key of each half;
//! - `sort`: 0x53e67a0 orders 136-byte level rows by a signed key (L1Map::from_unique_rows).
//!
//! Only cases that a price can reach through our `Book` are replayed here; the others are
//! counted and named in the packet README.

use node115_assets::pdi::Side;
use node115_assets::qtys::{Px, RecordingOverflowSink, Sz};
use node115_orderbook::tif_name_codec::Tif;
use node115_orderbook::{Book, InsertError, InsertOrderRequest, SlabError};

const VECTORS: &str = include_str!("../../../research/work-items/RE-006-node115-level-key-sign/vectors.tsv");

fn rows(group: &str) -> Vec<Vec<&'static str>> {
    VECTORS
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .filter(|r| r[0] == group)
        .collect()
}

fn keys(field: &str) -> Vec<i64> {
    if field == "-" { Vec::new() } else { field.split(',').map(|k| k.parse().unwrap()).collect() }
}

fn req(oid: u64, side: Side, px: u64) -> InsertOrderRequest {
    InsertOrderRequest {
        oid,
        user: [oid as u8; 20],
        side,
        limit_px: Px(px),
        sz: Sz(1),
        tif: Tif::Gtc,
        reduce_only: false,
        timestamp: 1_000 + oid,
        cloid: None,
        builder: None,
    }
}

/// Rest one order per key on the side the key's sign belongs to (#115: side byte 0 negates).
fn book_from_keys(side: Side, keys: &[i64]) -> Book {
    let mut book = Book::new();
    let mut sink = RecordingOverflowSink::default();
    for (i, &k) in keys.iter().enumerate() {
        let r = req(1 + i as u64, side, k.unsigned_abs());
        book.append_resting(&r, Sz(1), None, &mut sink).unwrap();
    }
    book
}

#[test]
fn insert_key_matches_target_sign_and_half() {
    let cases = rows("insert");
    assert_eq!(cases.len(), 16);
    for r in cases {
        let side_byte: u8 = r[1].parse().unwrap();
        let px: u64 = r[2].parse().unwrap();
        let side = Side::from_raw_byte(side_byte);
        if r[3] == "panic" {
            // #115 unwraps i64::try_from(px) (l1/src/book/level.rs:32:54) and aborts; ours refuses
            // the order with an error and creates no level.
            assert_eq!(r[4], "l1/src/book/level.rs:32:54");
            let mut book = Book::new();
            let mut sink = RecordingOverflowSink::default();
            assert_eq!(
                book.append_resting(&req(1, side, px), Sz(1), None, &mut sink),
                Err(InsertError::Slab(SlabError::NegativePriceKey))
            );
            assert_eq!(book.best_px(side), None);
            continue;
        }
        let half: u64 = r[3].parse().unwrap();
        let key: i64 = r[4].parse().unwrap();
        // Half 0 is at book+0xa8, half 1 at book+0xc8 (32 bytes each).
        assert_eq!(half, 0xa8 + 0x20 * u64::from(side_byte));
        assert_eq!(side.signed_price_key(px), key, "side {side_byte} px {px}");
        assert_eq!(side, if side_byte == 0 { Side::Bid } else { Side::Ask });
        let book = book_from_keys(side, &[key]);
        assert_eq!(book.best_px(side), Some(Px(px)));
    }
}

#[test]
fn best_price_is_first_key_magnitude() {
    let mut replayed = 0;
    for r in rows("best") {
        let (bids, asks) = (keys(r[1]), keys(r[2]));
        let want: [u64; 2] = [r[3].parse().unwrap(), r[4].parse().unwrap()];
        // Reachable through insert: bid keys negative and above i64::MIN, ask keys positive.
        let reachable = bids.iter().all(|&k| k < 0 && k != i64::MIN) && asks.iter().all(|&k| k > 0);
        if !reachable {
            continue;
        }
        replayed += 1;
        let bid_book = book_from_keys(Side::Bid, &bids);
        let ask_book = book_from_keys(Side::Ask, &asks);
        let got = [
            bid_book.best_px(Side::Bid).map_or(0, |p| p.raw()),
            ask_book.best_px(Side::Ask).map_or(0, |p| p.raw()),
        ];
        assert_eq!(got, want, "bids {bids:?} asks {asks:?}");
    }
    assert_eq!(replayed, 6);
}

#[test]
fn level_order_is_signed_key_order() {
    let cases = rows("sort");
    assert_eq!(cases.len(), 4);
    for r in cases {
        let input = keys(r[1]);
        let want = keys(r[2]);
        let ids: Vec<usize> = r[3].split(',').map(|i| i.parse().unwrap()).collect();
        // Our half is a BTreeMap<i64, _>: same comparator, and #115's insertion sort is stable.
        let mut ours: Vec<(i64, usize)> = input.iter().copied().zip(0..).collect();
        ours.sort_by_key(|&(k, _)| k);
        assert_eq!(ours.iter().map(|&(k, _)| k).collect::<Vec<_>>(), want);
        assert_eq!(ours.iter().map(|&(_, i)| i).collect::<Vec<_>>(), ids);
        // One-sided inputs also go through Book: L2 order is the target row order.
        for side in [Side::Bid, Side::Ask] {
            let sign_ok = |k: i64| if side == Side::Bid { k < 0 && k != i64::MIN } else { k > 0 };
            let mut distinct = input.clone();
            distinct.sort_unstable();
            distinct.dedup();
            if !input.iter().all(|&k| sign_ok(k)) || distinct.len() != input.len() {
                continue;
            }
            let book = book_from_keys(side, &input);
            let l2: Vec<u64> = book.l2_levels(side, usize::MAX).iter().map(|l| l.px.raw()).collect();
            assert_eq!(l2, want.iter().map(|k| k.unsigned_abs()).collect::<Vec<_>>());
        }
    }
}
