// MIT. Independent logical adapter for the enabled book diagnostic.
use node115_assets::{
    pdi::Side,
    qtys::{NoopOverflowSink, Px, Sz},
};
use node115_orderbook::{Book, InsertOrderRequest, tif_name_codec::Tif};
use std::collections::HashMap;
use std::io::{self, BufRead};

struct Entry {
    price: u64,
    size: u64,
    next: Option<u64>,
}
#[derive(Default)]
struct Snapshot {
    // OIDs stand in for live slot addresses. Missing references terminate a chain.
    orders: HashMap<u64, Entry>,
    levels: [Vec<(u64, Option<u64>, Option<u64>)>; 2],
}
impl Snapshot {
    fn capture(book: &Book) -> Self {
        let mut out = Self::default();
        for (side, half) in [Side::Bid, Side::Ask].into_iter().zip(&mut out.levels) {
            let mut cursor = book.best_order(side);
            while let Some(o) = cursor {
                let px = o.limit_px.0;
                if half.last().map(|x| x.0) != Some(px) {
                    // Plain GTC fixtures start with the cached cursor at the head.
                    half.push((px, Some(o.oid), Some(o.oid)));
                }
                cursor = book.next_resting_order(o, false);
                let next = cursor.filter(|n| n.limit_px.0 == px).map(|n| n.oid);
                out.orders.insert(
                    o.oid,
                    Entry {
                        price: px,
                        size: o.sz.0,
                        next,
                    },
                );
            }
        }
        out
    }
    fn audit(&self, mode: u32, mut emit: impl FnMut(String)) -> &'static str {
        if mode == 0 {
            return "return";
        }
        let [bid, ask] = self.levels.each_ref().map(|v| v.first().map_or(0, |x| x.0));
        emit(format!("bbo={bid}/{ask}"));
        if bid != 0 && ask != 0 && bid >= ask {
            return "cross";
        }
        emit("parallel".into());
        for (side, half) in self.levels.iter().enumerate() {
            for &(px, head, _) in half {
                emit(format!("L{side}:{px}"));
                let mut sum = 0u64;
                let mut cursor = head;
                let mut budget = self.orders.len();
                while let Some((id, o)) =
                    cursor.and_then(|id| self.orders.get(&id).map(|o| (id, o)))
                {
                    assert!(budget > 0, "unsupported cycle");
                    budget -= 1;
                    emit(format!("@{id}"));
                    if o.price > i64::MAX as u64 {
                        return "negative";
                    }
                    if o.size > u64::MAX - sum {
                        emit("overflow".into());
                    }
                    sum = sum.saturating_add(o.size);
                    emit(format!("+{sum}"));
                    cursor = o.next;
                }
            }
        }
        for (side, half) in self.levels.iter().enumerate() {
            for &(px, _, mut cached) in half {
                emit(format!("check{side}:{px}"));
                let mut budget = self.orders.len();
                while let Some((id, o)) =
                    cached.and_then(|id| self.orders.get(&id).map(|o| (id, o)))
                {
                    assert!(budget > 0, "unsupported cycle");
                    budget -= 1;
                    emit(format!("~{id}"));
                    if o.price > i64::MAX as u64 {
                        return "cached-negative";
                    }
                    cached = o.next;
                }
            }
        }
        "return"
    }
}
fn main() {
    let mut book = Book::new();
    let mut snap = Snapshot::default();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace();
        let op = words.next().unwrap();
        let mut number = || words.next().unwrap().parse::<u64>().unwrap();
        match op {
            "reset" => book = Book::new(),
            "place" => {
                let oid = number();
                let side = if number() == 0 { Side::Bid } else { Side::Ask };
                let request = InsertOrderRequest {
                    oid,
                    user: [1; 20],
                    side,
                    limit_px: Px(number()),
                    sz: Sz(number()),
                    tif: Tif::Gtc,
                    reduce_only: false,
                    timestamp: 25000,
                    cloid: None,
                    builder: None,
                };
                book.append_resting(&request, request.sz, None, &mut NoopOverflowSink)
                    .unwrap();
            }
            "cancel" => {
                book.cancel_order(&[1; 20], number(), &mut NoopOverflowSink)
                    .unwrap();
            }
            "snapshot" => snap = Snapshot::capture(&book),
            "key" => {
                let side = number() as usize;
                snap.levels[side][0].0 = number();
            }
            "size" => {
                let id = number();
                snap.orders.get_mut(&id).unwrap().size = number();
            }
            "price" => {
                let id = number();
                snap.orders.get_mut(&id).unwrap().price = number();
            }
            "vacant" => {
                snap.orders.remove(&number()).unwrap();
            }
            "cut" => snap.orders.get_mut(&number()).unwrap().next = None,
            "head" => snap.levels[number() as usize][0].1 = None,
            "cursor" => {
                let side = number() as usize;
                snap.levels[side][0].2 = Some(number());
            }
            "run" => {
                let result = snap.audit(number() as u32, |s| print!("{s} "));
                println!("{result}");
            }
            _ => panic!("invalid operation"),
        }
    }
}
