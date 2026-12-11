use std::io::{self, BufRead};
use node115_assets::{pdi::Side, qtys::{NoopOverflowSink, Px, Sz}};
use node115_orderbook::{Book, InsertOrderRequest, UnboundedRiskOracle, tif_name_codec::Tif};
fn main() {
    let mut book = Book::new();
    let mut risk = UnboundedRiskOracle::default();
    let mut sink = NoopOverflowSink;
    for event in io::stdin().lock().lines() {
        let event = event.unwrap();
        let mut fields = event.split_whitespace();
        let kind = fields.next().unwrap();
        let tag: u8 = fields.next().unwrap().parse().unwrap();
        let owner = [tag; 20];
        match kind {
            "add" => {
                let oid = fields.next().unwrap().parse().unwrap();
                book.insert_order(InsertOrderRequest {
                    oid, user: owner, side: Side::Ask, limit_px: Px(100 + tag as u64),
                    sz: Sz(1), tif: Tif::Gtc, reduce_only: false, timestamp: 0, cloid: None,
                }, &mut risk, &mut sink).unwrap();
            }
            "drop" => {
                let oid = fields.next().unwrap().parse().unwrap();
                book.cancel_order(&owner, oid, &mut sink).unwrap();
            }
            "visit" => {
                let targets = book.cancel_all_for_user(&owner, &mut sink);
                for row in targets { print!("{} ", row.oid); }
            }
            _ => unreachable!(),
        }
        println!("| {} {}", book.open_order_count(&owner), book.total_open_orders());
    }
}
