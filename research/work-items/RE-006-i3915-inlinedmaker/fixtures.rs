// SPDX-License-Identifier: MIT
// Correlated synthetic dependencies for the independent Rust step. The same
// inputs are supplied at the corresponding target boundaries by replay.py.
use std::cell::RefCell;
use std::io::BufRead;

const FIRST: User = [
    1, 4, 97, 193, 78, 20, 106, 195, 95, 228, 34, 113, 189, 193, 19, 78, 227, 28, 112, 58,
];
const SECOND: User = [
    49, 202, 131, 149, 207, 131, 125, 224, 139, 36, 218, 63, 102, 14, 119, 118, 29, 251, 151, 75,
];

struct Trial {
    events: Vec<String>,
    maker: User,
    taker: User,
    sizes: [u64; 3],
    positions: [i64; 2],
    house: u64,
    tracker: usize,
    priority: u64,
    quote_layout: Option<u8>,
    margin: u8,
    once: bool,
    fault: String,
    position_calls: u8,
    returned: bool,
}
thread_local! {static TEST: RefCell<Option<Trial>> = const {RefCell::new(None)};}
fn state<T>(f: impl FnOnce(&mut Trial) -> T) -> T {
    TEST.with(|cell| f(cell.borrow_mut().as_mut().unwrap()))
}
fn event(text: String) {
    state(|s| s.events.push(text));
}
fn fault(name: &str) {
    if state(|s| s.fault == name) {
        std::panic::panic_any("injected");
    }
}
fn role(u: &User) -> usize {
    state(|s| {
        if *u == s.maker {
            0
        } else {
            assert_eq!(*u, s.taker);
            1
        }
    })
}
fn verify_house(h: &House) {
    assert_eq!(h.0[0], state(|s| s.house));
}
fn hex(u: &[u8]) -> String {
    u.iter().map(|v| format!("{v:02x}")).collect()
}
fn opt(v: Option<u64>) -> String {
    v.map(|n| n.to_string()).unwrap_or_else(|| "-".into())
}
fn special(user: &User) -> bool {
    event(format!("s{}", hex(user)));
    *user == FIRST || *user == SECOND
}
fn position(house: &House, user: User, asset: usize) -> i64 {
    verify_house(house);
    let i = role(&user);
    event(format!("p{i}.{asset}"));
    let k = state(|s| {
        s.position_calls += 1;
        s.position_calls
    });
    fault(&format!("p{k}"));
    state(|s| s.positions[i])
}
fn fee_rate(h: &House, req: FeeRequest) -> f64 {
    verify_house(h);
    let i = role(&req.user);
    assert_eq!(req.tracker.as_ptr() as usize, state(|s| s.tracker));
    let builder = req.builder.map(|b| b.fee);
    event(format!(
        "f{i}.{}.{}.{}.{}.{}",
        req.asset,
        req.mode,
        req.taker as u8,
        req.side as u8,
        opt(builder)
    ));
    fault(&format!("f{i}"));
    [0.03125, -0.0625][i]
}
fn caps(
    h: &House,
    asset: usize,
    user: &User,
    side: Side,
    price: u64,
    kind: &[u64; 2],
    rate: f64,
    balance: u64,
) -> (u64, u64) {
    verify_house(h);
    let i = role(user);
    assert_eq!(*kind, [0; 2]);
    assert_eq!(balance, 0);
    event(format!(
        "c{i}.{asset}.{}.{price}.{}",
        side as u8,
        rate.to_bits()
    ));
    fault(&format!("c{i}"));
    state(|s| (s.sizes[i], s.sizes[2]))
}
fn observe() {
    if state(|s| s.once) {
        event("once".into());
        fault("once");
    }
}
fn quote_priority(
    bid: u32,
    asset: usize,
    price: u64,
    lots: u64,
    world: &Exchange,
) -> Result<u64, Failure> {
    assert_eq!(world.tracker.as_ptr() as usize, state(|s| s.tracker));
    event(format!("q{bid}.{asset}.{price}.{lots}"));
    fault("q");
    // Joined priority controls use a single token at unit price and
    // equal scales. Under those inputs both conversions are identities.
    if let Some(layout) = state(|s| s.quote_layout) {
        if layout == 3 {
            return Err(Failure::Missing);
        }
        let nominal = price
            .checked_mul(lots)
            .filter(|&q| q < i64::MAX as u64)
            .ok_or(Failure::Notional)?;
        if nominal > u64::MAX / 10_000 {
            return Err(Failure::Amount);
        }
        let fraction = f64::from(bid) / 100_000_000.0;
        if fraction > 1.01 {
            return Err(Failure::Limit);
        }
        return Ok((fraction * (100 * nominal) as f64).ceil() as u64);
    }
    match state(|s| s.priority) {
        0x6d => Err(Failure::Amount),
        0xb6 => Err(Failure::Limit),
        0x10a => Err(Failure::Missing),
        _ => Ok(0x123456789abcdef0),
    }
}
fn check(h: &House, fill: &Fill) -> [bool; 2] {
    verify_house(h);
    event(format!("v{}", show_fill(fill)));
    fault("v");
    let m = state(|s| s.margin);
    [m & 1 != 0, m & 2 != 0]
}
impl Drop for Builder {
    fn drop(&mut self) {
        // Input rows reserve three spare elements. Only owned clones have
        // capacity == length. Record their destruction before deallocation.
        let cap = self.rows.capacity();
        if cap != 0 && cap == self.rows.len() {
            let phase = if state(|s| s.returned) { "r" } else { "d" };
            event(format!("{phase}{}.{}", self.fee, cap * 32));
        }
    }
}
fn show_leg(leg: &Leg) -> String {
    assert!(leg.detail.is_none());
    let client = leg.client.map(|v| hex(&v)).unwrap_or_else(|| "-".into());
    let b = leg
        .builder
        .as_ref()
        .map(|b| {
            let words = b
                .rows
                .iter()
                .flatten()
                .map(|n| hex(&n.to_le_bytes()))
                .collect::<String>();
            format!(
                "{}:{}:{}:{}:{}",
                b.fee,
                hex(&b.user),
                b.rows.capacity(),
                b.rows.len(),
                words
            )
        })
        .unwrap_or_else(|| "-".into());
    format!(
        "{}.{}.{}.{}.{}.{}.{}",
        hex(&leg.user),
        leg.position.unwrap(),
        leg.oid,
        opt(leg.extra),
        client,
        opt(leg.priority),
        b
    )
}
fn show_fill(f: &Fill) -> String {
    format!(
        "{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}",
        show_leg(&f.legs[0]),
        show_leg(&f.legs[1]),
        f.price,
        f.asset,
        f.lots,
        f.notional,
        f.zero,
        f.clock[0],
        f.clock[1],
        f.clock[2],
        f.side as u8
    )
}
fn builder(i: u64, n: i32) -> Option<Builder> {
    if n < 0 {
        return None;
    }
    let mut rows = Vec::with_capacity(n as usize + 3);
    for j in 0..n as u64 {
        rows.push([i + 3, j + 5, (i + 1) * 0x1234567890abcd, u64::MAX - j]);
    }
    Some(Builder {
        fee: 101 + i,
        user: [171 + i as u8; 20],
        rows,
    })
}
fn run(line: &str) -> String {
    let values: Vec<_> = line.split_whitespace().collect();
    let n = |i: usize| values[i].parse::<u64>().unwrap();
    let si = |i: usize| values[i].parse::<i64>().unwrap();
    let asset = n(0) as usize;
    let side = if n(1) == 0 { Side::Bid } else { Side::Ask };
    let mut user_a = [37; 20];
    let mut user_b = [52; 20];
    match n(2) {
        1 => user_b = user_a,
        2 => {
            user_a = FIRST;
            user_b = SECOND;
        }
        3 => user_b = FIRST,
        4 => {
            user_b = user_a;
            user_b[19] ^= 1;
        }
        5 => {
            user_b = user_a;
            user_b[0] ^= 1;
        }
        6 => user_a = SECOND,
        _ => {}
    }
    let w = Exchange {
        head: [0; 12],
        clock: [1432778632, 267242409, 16909060],
        padding: [0; 0x7c0 - 0x6c],
        houses: vec![House([0; 162]), House([1; 162])],
        tracker: [0; 0x3c2],
        mode: n(16) as u8,
    };
    let m = Maker {
        prefix: [0; 15],
        builder: builder(0, si(13) as i32),
        terms: [0; 2],
        reduce_only: n(5) != 0,
        client: (n(15) & 1 != 0).then_some([81; 16]),
        side: side.opposite(),
        flags: [0; 13],
        lots: n(3),
        other: 0,
        oid: 0x123400000099,
        user: user_a,
    };
    let t = Taker {
        extra: (n(15) & 4 != 0).then_some(0x234567890abcdef0),
        builder: builder(1, si(14) as i32),
        bid: (n(15) & 8 != 0).then_some(n(18) as u32),
        price: n(8),
        oid: 0x789a00000077,
        user: user_b,
        side,
        client: (n(15) & 2 != 0).then_some([98; 16]),
    };
    let trial = Trial {
        events: vec![],
        maker: user_a,
        taker: user_b,
        sizes: [n(9), n(10), n(11)],
        positions: [si(6), si(7)],
        house: n(0) / 10000,
        tracker: w.tracker.as_ptr() as usize,
        priority: n(17),
        quote_layout: values.get(21).map(|n| n.parse().unwrap()),
        margin: n(12) as u8,
        once: n(19) != 0,
        fault: values[20].into(),
        position_calls: 0,
        returned: false,
    };
    TEST.with(|s| {
        s.replace(Some(trial));
    });
    let reply = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        evaluate(asset, &m, &w, &t, n(4))
    }));
    let end = match reply {
        Ok(decision) => {
            let tag = match decision.failed {
                None => 27,
                Some(Reject::Margin) => 3,
                Some(Reject::Capacity) => 4,
                _ => unreachable!(),
            };
            let output = format!(
                "{}:{}:{}:{}",
                decision.reason,
                tag,
                decision.left,
                decision
                    .fill
                    .as_ref()
                    .map(show_fill)
                    .unwrap_or_else(|| "-".into())
            );
            state(|s| s.returned = true);
            drop(decision);
            output
        }
        Err(payload) => {
            if values[20] != "-" {
                assert_eq!(payload.downcast_ref::<&str>(), Some(&"injected"));
            } else {
                let msg = payload
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| payload.downcast_ref::<&str>().copied())
                    .unwrap_or("");
                assert!(
                    msg.contains("Option::unwrap()") || msg.contains("Result::unwrap()"),
                    "{msg}"
                );
            }
            "panic".into()
        }
    };
    let trace = state(|s| s.events.join(","));
    format!("{end} {trace}")
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for line in std::io::stdin().lock().lines() {
        println!("{}", run(&line.unwrap()));
    }
}
