//! Differential #115 perp sweep and rest checks. See RE-006-i3915-pair23-A-perp-price.
use node115_assets::pdi::Side;
use node115_assets::qtys::{Px, RecordingOverflowSink, Sz, Szi};
use node115_orderbook::slab::OrderBuilder;
use node115_orderbook::tif_name_codec::Tif;
use node115_orderbook::{
    Book, BookKind, BookRiskOracle, InsertError, InsertOrderRequest, OrderStatus,
    RestingCancelReason, UnboundedRiskOracle,
};
use std::cell::RefCell;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-006-i3915-pair23-A-perp-price/vectors.tsv");
const USERS: [(&str, [u8; 20]); 4] = [
    ("A", [0x91; 20]),
    ("B", [0x23; 20]),
    ("C", [0x57; 20]),
    ("E", [0x69; 20]),
];

#[derive(Default)]
struct Market {
    positions: UnboundedRiskOracle,
    checks: RefCell<Vec<String>>,
}

impl BookRiskOracle for Market {
    fn perp_price_allowed(&self, side: Side, px: Px) -> bool {
        // The fixture's unflagged market has mark 50,000 and first leverage 25.
        // Keep binary64 division before subtraction, including at +/-4%.
        let delta = px.raw() as f64 / 50_000.0 - 1.0;
        let adverse = if side == Side::Ask { -delta } else { delta };
        let allowed = adverse <= 1.0 / 25.0;
        self.checks.borrow_mut().push(format!(
            "{}:{}:{}",
            side.as_u8(),
            px.raw(),
            u8::from(allowed)
        ));
        allowed
    }

    fn signed_position(&self, user: &[u8; 20]) -> Szi {
        self.positions.signed_position(user)
    }

    fn max_trade_sz(
        &self,
        _: &[u8; 20],
        _: Side,
        _: Px,
        wanted: Sz,
        _: Option<&OrderBuilder>,
    ) -> Sz {
        wanted
    }

    fn on_fill(&mut self, taker: &[u8; 20], maker: &[u8; 20], side: Side, px: Px, size: Sz) {
        self.positions.on_fill(taker, maker, side, px, size);
    }
}

fn joined(values: impl IntoIterator<Item = String>) -> String {
    let text = values.into_iter().collect::<Vec<_>>().join(",");
    if text.is_empty() { "-".into() } else { text }
}

fn request(row: &[&str]) -> InsertOrderRequest {
    InsertOrderRequest {
        oid: row[1].parse().unwrap(),
        user: USERS.iter().find(|u| u.0 == row[2]).unwrap().1,
        side: match row[3] {
            "0" => Side::Bid,
            "1" => Side::Ask,
            _ => panic!("bad side"),
        },
        limit_px: Px(row[4].parse().unwrap()),
        sz: Sz(row[5].parse().unwrap()),
        tif: match row[6] {
            "0" => Tif::Alo,
            "1" => Tif::Ioc,
            "2" => Tif::Gtc,
            _ => panic!("bad TIF"),
        },
        timestamp: 1_735_689_625_000,
        reduce_only: false,
        cloid: None,
        builder: None,
    }
}

#[test]
fn crossing_levels_and_remainder_match_115() {
    let mut name = "";
    let mut cases = 0;
    let mut book = Book::new();
    let mut market = Market::default();
    let mut sink = RecordingOverflowSink::default();
    for line in VECTORS.lines().skip(1) {
        let row: Vec<_> = line.split('\t').collect();
        assert_eq!(row.len(), 15);
        if row[0] != name {
            cases += 1;
            name = row[0];
            book = Book::new();
            market = Market::default();
        }
        let req = request(&row);
        let oid = req.oid;
        let lots = req.sz;
        let result = book.insert_order(req, &mut market, &mut sink);
        let checks = joined(market.checks.take());
        assert_eq!(checks, row[7], "{name}/{oid}: price calls");
        match result {
            Err(error) => {
                let reply = match error {
                    InsertError::BadAloPx { .. } => "err:6",
                    InsertError::IocCancel => "err:8",
                    InsertError::PriceBand => "err:19",
                    other => panic!("{name}/{oid}: unexpected {other:?}"),
                };
                assert_eq!(reply, row[8], "{name}/{oid}");
                assert_eq!(row[9], "-");
            }
            Ok(out) => {
                let rest = matches!(out.status, OrderStatus::Resting { .. });
                assert_eq!(
                    format!("ok:{oid}:{}", u8::from(rest)),
                    row[8],
                    "{name}/{oid}"
                );
                let fills = joined(
                    out.fills
                        .iter()
                        .map(|f| format!("{}:{}:{}", f.maker_oid, f.px.raw(), f.sz.raw())),
                );
                assert_eq!(fills, row[9], "{name}/{oid}: maker fills");
                let cancelled = joined(out.cancelled_resting.iter().map(|(id, reason)| {
                    assert_eq!(*reason, RestingCancelReason::SelfTrade);
                    format!("{id}:9")
                }));
                assert_eq!(cancelled, row[10], "{name}/{oid}: maker cancellations");
                let filled = Sz(out.fills.iter().map(|f| f.sz.raw()).sum());
                let remaining = Sz(lots.raw() - filled.raw());
                let expected = if checks.ends_with(":0") {
                    assert!(!filled.is_zero());
                    OrderStatus::PriceBand {
                        filled,
                        cancelled: remaining,
                    }
                } else if rest {
                    OrderStatus::Resting { oid, remaining }
                } else if remaining.is_zero() {
                    OrderStatus::Filled
                } else {
                    OrderStatus::IocRemainderCancelled {
                        filled,
                        cancelled: remaining,
                    }
                };
                assert_eq!(out.status, expected, "{name}/{oid}: disposition");
            }
        }
        assert_eq!(
            book.last_trade_px().unwrap_or(Px(0)).raw(),
            row[11].parse::<u64>().unwrap(),
            "{name}/{oid}: last"
        );
        assert_eq!(
            book.total_sz().raw(),
            row[12].parse::<u64>().unwrap(),
            "{name}/{oid}: total"
        );
        let live = joined(book.open_orders().iter().map(|o| {
            let user = USERS.iter().find(|u| u.1 == o.user).unwrap().0;
            format!(
                "{}:{user}:{}:{}:{}:{}",
                o.oid,
                o.side.as_u8(),
                o.limit_px.raw(),
                o.sz.raw(),
                o.orig_sz.raw()
            )
        }));
        assert_eq!(live, row[13], "{name}/{oid}: FIFO");
        let positions = joined(USERS.iter().filter_map(|(user, addr)| {
            let pos = market.signed_position(addr).raw();
            (pos != 0).then(|| format!("{user}:{pos}"))
        }));
        assert_eq!(positions, row[14], "{name}/{oid}: positions");
        book.assert_not_crossed();
    }
    assert!(sink.events.is_empty());
    assert_eq!(cases, 34);
}

#[test]
fn spot_does_not_consult_the_perp_band() {
    let mut book = Book::new_with_kind(BookKind::Spot);
    let mut market = Market::default();
    let mut sink = RecordingOverflowSink::default();
    for order in [
        request(&["", "100", "A", "1", "52000", "500", "2"]),
        request(&["", "101", "E", "0", "52000", "500", "2"]),
    ] {
        book.insert_order(order, &mut market, &mut sink).unwrap();
    }
    assert!(market.checks.take().is_empty());
    assert_eq!(book.last_trade_px(), Some(Px(52000)));
}
