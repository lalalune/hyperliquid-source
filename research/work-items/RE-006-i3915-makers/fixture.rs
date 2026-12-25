// SPDX-License-Identifier: MIT
//! Synthetic test boundaries for the offline per-maker comparison.
use super::*;
use std::{cell::RefCell, io::BufRead};

type Case = [i128; 20];
#[derive(Default)]
struct Trace {
    input: Case,
    events: String,
    positions: u8,
    live: [usize; 2],
}
thread_local! {static TRACE:RefCell<Trace>=RefCell::new(Trace::default());}
fn trace<R>(f: impl FnOnce(&mut Trace) -> R) -> R {
    TRACE.with(|t| f(&mut t.borrow_mut()))
}
fn address(n: u8) -> Address {
    std::array::from_fn(|i| n + i as u8)
}
fn users(mask: i128) -> [Address; 2] {
    let m = address(1);
    let t = if mask & 4 != 0 {
        m
    } else if mask & 8 != 0 {
        let mut u = m;
        u[19] += 1;
        u
    } else {
        address(51)
    };
    [m, t]
}
fn role(u: &Address) -> usize {
    trace(|t| users(t.input[8]).iter().position(|p| p == u).unwrap())
}
fn evt(id: usize, pair: &str) {
    trace(|t| t.events.push(pair.as_bytes()[id] as char))
}
fn leg(id: usize, i: usize) -> [u64; 4] {
    std::array::from_fn(|j| ((id + 1) * 1000 + i * 4 + j) as u64)
}
fn builder(id: usize, n: i128) -> Option<Builder> {
    (n >= 0).then(|| {
        let mut legs = Vec::with_capacity(n as usize + 2);
        for i in 0..n as usize {
            legs.push(leg(id, i))
        }
        Builder {
            legs,
            fee: 88 + id as u64,
            user: address(101 + id as u8),
        }
    })
}
fn client(i: usize) -> [u8; 16] {
    std::array::from_fn(|j| (i * 20 + j + 141) as u8)
}
// Log nonempty copies only. In particular dropping an input after a case
// never counts as dropping a cloned vector.
impl Drop for Builder {
    fn drop(&mut self) {
        let id = (self.fee - 88) as usize;
        if !self.legs.is_empty() && trace(|t| t.live[id] != self.legs.as_ptr() as usize) {
            evt(id, "dD");
        }
    }
}
pub(super) fn initialize() -> [u64; 3] {
    [0; 3]
}
pub(super) fn reserved(user: &Address) -> bool {
    let id = role(user);
    evt(id, "rR");
    trace(|t| t.input[8] & (1 << id) != 0)
}
pub(super) fn position(c: &Clearing, user: Address, asset: usize) -> i64 {
    let id = role(&user);
    evt(id, "pP");
    trace(|t| {
        assert_eq!(c.before[10], (asset / 10000) as u64);
        assert_eq!(asset as i128, t.input[1]);
        t.positions += 1;
        if t.positions as i128 == t.input[19] {
            panic!("position")
        }
        if id == 0 {
            t.input[7] as i64
        } else {
            -29
        }
    })
}
fn check_side(i: usize, side: Side, v: Case) {
    assert_eq!(side as i128, v[2] ^ (1 - i as i128));
}
pub(super) fn fee(c: &Clearing, f: Fee<'_>) -> f64 {
    let id = role(&f.user);
    evt(id, "fF");
    trace(|t| {
        let v = t.input;
        assert_eq!(c.before[10], (v[1] / 10000) as u64);
        assert_eq!(f.asset as i128, v[1]);
        assert_eq!(f.taker as usize, id);
        check_side(id, f.side, v);
        assert_eq!(f.mode, 7);
        assert_eq!(f.tracker[0], 41);
        assert_eq!(
            f.builder.map_or(0, |b| b.legs.as_ptr() as usize),
            t.live[id]
        );
    });
    [-0.125, 0.25][id]
}
pub(super) fn limits(
    c: &Clearing,
    asset: usize,
    user: &Address,
    side: Side,
    price: u64,
    kind: &[u64; 2],
    rate: f64,
    flags: u64,
) -> (u64, u64) {
    let id = role(user);
    evt(id, "lL");
    trace(|t| {
        let v = t.input;
        assert_eq!(c.before[10], (v[1] / 10000) as u64);
        check_side(id, side, v);
        assert_eq!(
            (asset as i128, price as i128, *kind, rate, flags),
            (v[1], v[5], [0, 0], [-0.125, 0.25][id], 0)
        );
        (v[9 + id] as u64, if id == 0 { 9999 } else { v[11] as u64 })
    })
}
fn show_user(s: &Participant) -> String {
    let id = role(&s.user);
    let val = |v: Option<u64>| v.map_or_else(|| "-".into(), |u| u.to_string());
    assert!(s.extra.is_none());
    if let Some(c) = s.client {
        assert_eq!(c, client(id))
    }
    let n = s.builder.as_ref().map_or(-1, |b| {
        assert_eq!((b.fee, b.user), (88 + id as u64, address(101 + id as u8)));
        assert_eq!(b.legs.len(), b.legs.capacity());
        if !b.legs.is_empty() {
            assert_ne!(b.legs.as_ptr() as usize, trace(|t| t.live[id]));
        }
        for (i, row) in b.legs.iter().enumerate() {
            assert_eq!(*row, leg(id, i));
        }
        b.legs.len() as i32
    });
    format!(
        "{id},{},{},{},{},{},{n}",
        s.position.unwrap(),
        s.oid,
        val(s.meta),
        val(s.priority),
        s.client.is_some() as u8
    )
}
fn show(f: &Fill) -> String {
    assert_eq!(f.other, 0);
    assert_eq!(f.time, [31, 32, 33]);
    format!(
        "{},{},{},{},{}[{}][{}]",
        f.price,
        f.asset,
        f.lots,
        f.notional,
        f.taker as u8,
        show_user(&f.sides.0[0]),
        show_user(&f.sides.0[1])
    )
}
pub(super) fn margins(c: &Clearing, f: &Fill) -> [bool; 2] {
    assert_eq!(c.before[10], (f.asset / 10000) as u64);
    let line = show(f);
    trace(|t| {
        t.events += &format!("M({line})");
        if t.input[19] == 3 {
            panic!("margin")
        }
        let bits = t.input[12];
        [bits & 1 != 0, bits & 2 != 0]
    })
}
pub(super) fn spot_price(_spot: &Spot, _token: usize) -> u64 {
    unreachable!("fixture price missing")
}
pub(super) fn spot_quote(spot: &Spot, token: u64, amount: u64) -> u64 {
    let p = match &spot.prices {
        Prices::Tree(m) => m[&(token as usize)],
        Prices::Ring(q) => q.iter().find(|p| p.0 == token as usize).unwrap().1,
    };
    // Test boundary for 0x3c49220. Quote token 0 uses scale 1.
    let scale = if token == 0 {
        1
    } else {
        spot.tokens[token as usize].scale()
    };
    amount
        .checked_mul(p)
        .map(|r| r / scale)
        .filter(|&r| r < u64::MAX / 100)
        .unwrap_or(amount)
}

fn evaluate<const N: usize>(
    v: Case,
    call: fn(usize, &Maker, &World<N>, &Taker, u64) -> ResultRow,
) -> String {
    let side = if v[2] == 0 { Side::Bid } else { Side::Ask };
    let [maker, taker] = users(v[8]);
    let m = Maker {
        prefix: [0; 15],
        builder: builder(0, v[15]),
        terms: [0; 2],
        reduce: v[6] != 0,
        client: (v[17] & 1 != 0).then(|| client(0)),
        side: side.flip(),
        flags: [0; 13],
        lots: v[4] as u64,
        other: 0,
        oid: 77,
        user: maker,
    };
    let t = Taker {
        meta: (v[17] & 4 != 0).then_some(1234),
        builder: builder(1, v[16]),
        bid: u32::try_from(v[13]).ok(),
        price: v[5] as u64,
        oid: 78,
        user: taker,
        side,
        client: (v[17] & 2 != 0).then(|| client(1)),
    };
    let entries = [(0, 1), (1, 27), (2, 317)];
    let prices = if v[14] == 2 {
        Prices::Tree(entries.into_iter().collect())
    } else {
        Prices::Ring(entries.into_iter().collect())
    };
    let tokens = [0, 1, 2]
        .into_iter()
        .map(|i| Token {
            before: [0; 9],
            size_decimals: 2,
            wei_decimals: 2 + i,
            after: [0; 0x10e],
        })
        .collect();
    let spot = Spot {
        first: [0; 3],
        tokens,
        rest: [0; 75],
        prices,
    };
    let dexes = (0..2)
        .map(|i| {
            let mut before = [0; 11];
            before[10] = i;
            Clearing {
                before,
                quote: v[18] as u64,
                after: [0; 150],
            }
        })
        .collect();
    let w = World {
        head: [0; 11],
        depth: 0,
        time: [31, 32, 33],
        clock_tail: 0,
        spare: [0; 2],
        special: (v[14] != 0).then_some(2),
        spot,
        reserved: [0; N],
        dexes,
        tracker: [41; 0x3c2],
        mode: 7,
    };
    trace(|tr| {
        *tr = Trace {
            input: v,
            live: [&m.builder, &t.builder]
                .map(|b| b.as_ref().map_or(0, |a| a.legs.as_ptr() as usize)),
            ..Trace::default()
        }
    });
    let value = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        call(v[1] as usize, &m, &w, &t, v[3] as u64)
    }));
    let before = trace(|tr| tr.events.clone());
    let result = match value {
        Ok(r) => {
            let status = match r.reject {
                None => "-",
                Some(OrderError::Margin) => "3",
                Some(OrderError::Capacity) => "4",
                _ => unreachable!(),
            };
            format!(
                "{} {} {} {}",
                r.reason,
                status,
                r.remaining,
                r.fill.as_ref().map_or_else(|| "-".to_owned(), show)
            )
        }
        Err(e) => {
            let message = e
                .downcast_ref::<String>()
                .map(|s| s.as_str())
                .or_else(|| e.downcast_ref::<&str>().copied())
                .unwrap();
            if message.contains("UnknownDex") {
                "!dex".into()
            } else if message.contains("Option::unwrap") {
                "!product".into()
            } else if matches!(message, "margin" | "position") {
                format!("!{message}")
            } else {
                std::panic::resume_unwind(e)
            }
        }
    };
    let after = trace(|tr| tr.events[before.len()..].to_owned());
    format!("{result} |{before}|{after}")
}

pub(super) fn run() {
    std::panic::set_hook(Box::new(|_| {}));
    for line in std::io::stdin().lock().lines() {
        let row: Case = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let out = if row[0] == 0 {
            evaluate(row, small)
        } else {
            evaluate(row, large)
        };
        println!("{out}");
    }
}
