//! Compare independently-authored Rust to target-derived snapshots. Parsing
//! and rendering are separate, with a roundtrip of *every* initial snapshot.
use super::*;
use std::collections::BTreeMap;
use std::fmt::Display;
use std::panic::{self, AssertUnwindSafe};

fn user(s: &str) -> User {
    [match s {
        "A" => 0x91,
        "B" => 0x23,
        "C" => 0x57,
        _ => panic!("user"),
    }; 20]
}
fn name(u: User) -> &'static str {
    ["A", "B", "C"].into_iter().find(|k| user(k) == u).unwrap()
}
fn hex(x: &[u8]) -> String {
    x.iter().map(|b| format!("{b:02x}")).collect()
}
fn bytes(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn client(s: &str) -> Option<Client> {
    (s != "-").then(|| bytes(s).try_into().unwrap())
}
fn decode_builder(s: &str) -> Option<Builder> {
    if s == "-" {
        return None;
    }
    let mut it = s.split(':');
    let v = it.next().unwrap();
    let mut list = vec![];
    if v != "-" {
        let raw = bytes(v);
        assert!(raw.len().is_multiple_of(32));
        for chunk in raw.chunks_exact(32) {
            list.push(std::array::from_fn(|i| {
                u64::from_le_bytes(chunk[i * 8..i * 8 + 8].try_into().unwrap())
            }))
        }
    }
    let value = it.next().unwrap().parse().unwrap();
    let address = bytes(it.next().unwrap()).try_into().unwrap();
    assert!(it.next().is_none());
    Some((list, value, address))
}
fn encode_builder(entry: &Option<Builder>) -> String {
    let Some((list, value, address)) = entry else {
        return "-".into();
    };
    let raw = list
        .iter()
        .flatten()
        .flat_map(|x| x.to_le_bytes())
        .collect::<Vec<_>>();
    format!(
        "{}:{}:{}",
        if raw.is_empty() {
            "-".into()
        } else {
            hex(&raw)
        },
        value,
        hex(address)
    )
}

fn list<T: Display>(rows: impl IntoIterator<Item = T>) -> String {
    let s = rows
        .into_iter()
        .map(|x| x.to_string())
        .collect::<Vec<_>>()
        .join(",");
    if s.is_empty() { "-".into() } else { s }
}
fn option<T: Display>(v: Option<T>) -> String {
    list(v)
}
fn fields(s: &str) -> impl Iterator<Item = &str> {
    s.split(',').filter(|x| *x != "-")
}
fn number<T: std::str::FromStr>(s: &str) -> T {
    s.parse().ok().unwrap()
}
fn opt<T: std::str::FromStr>(s: &str) -> Option<T> {
    (s != "-").then(|| number(s))
}
fn flag(s: &str) -> bool {
    match s {
        "1" => true,
        "0" => false,
        _ => panic!("bad flag"),
    }
}
fn decode_core(x: &[&str]) -> Core {
    assert_eq!(x.len(), 12);
    Core {
        lots: opt(x[0]),
        parent: opt(x[1]),
        peer: opt(x[2]),
        children: fields(x[3]).map(number).collect(),
        kind: number(x[4]),
        data: number(x[5]),
        builder: decode_builder(x[6]),
        price: number(x[7]),
        millis: number(x[8]),
        reduce: flag(x[9]),
        client: client(x[10]),
        side: flag(x[11]),
    }
}
fn encode_client(c: Option<Client>) -> String {
    c.map(|v| hex(&v)).unwrap_or_else(|| "-".into())
}
fn encode_core(c: &Core) -> String {
    format!(
        "{} {} {} {} {} {} {} {} {} {} {} {}",
        option(c.lots),
        option(c.parent),
        option(c.peer),
        list(&c.children),
        c.kind,
        c.data,
        encode_builder(&c.builder),
        c.price,
        c.millis,
        c.reduce as u8,
        encode_client(c.client),
        c.side as u8
    )
}
fn decode(raw: &str) -> Book {
    let mut b = Book::default();
    let mut users = BTreeMap::<User, Orders>::new();
    let mut large_users = false;
    let mut large_halves = [false; 2];
    for line in raw.lines() {
        let x: Vec<_> = line.split_whitespace().collect();
        match x[0] {
            "B" => {
                b.asset = number(x[1]);
                b.last = number(x[2]);
                b.total = number(x[3]);
                b.count = number(x[4]);
                b.free = number(x[5]);
            }
            "V" => b.orders.push(Err(number(x[1]))),
            "I" => assert!(b.slots.insert(number(x[1]), number(x[2])).is_none()),
            "R" => b.orders.push(Ok(Rest {
                prev: opt(x[1]),
                next: opt(x[2]),
                oid: number(x[3]),
                user: user(x[4]),
                size: number(x[5]),
                original: number(x[6]),
                position: flag(x[7]),
                tif: number(x[8]),
                priority: opt(x[9]),
                order: decode_core(&x[10..]),
            })),
            "W" => large_users = true,
            "H" => large_halves[number::<usize>(x[1])] = true,
            "L" => {
                let mut l = Level {
                    head: opt(x[3]),
                    tail: opt(x[4]),
                    cursor: opt(x[5]),
                    total: number(x[6]),
                    count: number(x[7]),
                    ..Default::default()
                };
                for data in fields(x[8]) {
                    let m: Vec<_> = data.split(':').collect();
                    l.queue.push_back(QueueEntry {
                        oid: number(m[0]),
                        priority: number(m[1]),
                        gap: 0,
                        clock: std::array::from_fn(|i| number(m[i + 2])),
                        tail: 0,
                    });
                }
                for data in fields(x[9]) {
                    let m: Vec<_> = data.split(':').collect();
                    l.priority
                        .insert(Priority(Reverse(number(m[1])), number(m[0])), number(m[2]));
                }
                b.halves[number::<usize>(x[1])].insert(number(x[2]), l);
            }
            "U" => {
                let mut u = Orders::default();
                u.active = fields(x[2]).map(number).collect();
                u.reduce = fields(x[3]).map(number).collect();
                if flag(x[4]) {
                    u.triggers = L1Map::Large(BTreeMap::new())
                }
                users.insert(user(x[1]), u);
            }
            "T" => {
                let u = users.get_mut(&user(x[1])).unwrap();
                let c = decode_core(&x[4..16]);
                let t = if flag(x[3]) {
                    Trigger::Normal(
                        c,
                        TriggerPx {
                            price: number(x[16]),
                            mode: number(x[17]),
                            stop: flag(x[18]),
                        },
                    )
                } else {
                    Trigger::Trailing(
                        c,
                        Trail {
                            absolute: number(x[16]),
                            delta: number(x[17]),
                            activation: number(x[18]),
                            best: number(x[19]),
                        },
                    )
                };
                let id = number(x[2]);
                match &mut u.triggers {
                    L1Map::Large(tree) => {
                        tree.insert(id, t);
                    }
                    L1Map::Small(ring) => ring.push_back((id, t)),
                }
            }
            "C" => {
                let index = b.clients.entry(user(x[1])).or_default();
                for data in fields(x[2]) {
                    let (k, id) = data.split_once(':').unwrap();
                    index.by_client.insert(client(k).unwrap(), number(id));
                }
                for data in fields(x[3]) {
                    let (k, id) = data.split_once(':').unwrap();
                    index.by_oid.insert(number(id), client(k).unwrap());
                }
            }
            _ => panic!("unknown input {line}"),
        }
    }
    b.users = if large_users {
        L1Map::Large(users)
    } else {
        L1Map::Small(users.into_iter().collect())
    };
    for (side, large) in large_halves.into_iter().enumerate() {
        if large {
            let L1Map::Small(r) = std::mem::take(&mut b.halves[side]) else {
                unreachable!()
            };
            b.halves[side] = L1Map::Large(r.into_iter().collect())
        }
    }
    b
}
fn encode(b: &Book) -> String {
    let mut out = vec![format!(
        "B {} {} {} {} {}",
        b.asset, b.last, b.total, b.count, b.free
    )];
    for (oid, i) in &b.slots {
        out.push(format!("I {oid} {i}"))
    }
    for o in &b.orders {
        out.push(match o {
            Err(i) => format!("V {i}"),
            Ok(r) => format!(
                "R {} {} {} {} {} {} {} {} {} {}",
                option(r.prev),
                option(r.next),
                r.oid,
                name(r.user),
                r.size,
                r.original,
                r.position as u8,
                r.tif,
                option(r.priority),
                encode_core(&r.order)
            ),
        });
    }
    for (side, half) in b.halves.iter().enumerate() {
        if half.is_large() {
            out.push(format!("H {side}"))
        }
        for (key, l) in half {
            let queue = list(l.queue.iter().map(|q| {
                format!(
                    "{}:{}:{}:{}:{}",
                    q.oid, q.priority, q.clock[0], q.clock[1], q.clock[2]
                )
            }));
            let priority = list(
                l.priority
                    .iter()
                    .map(|(Priority(Reverse(p), oid), i)| format!("{oid}:{p}:{i}")),
            );
            out.push(format!(
                "L {side} {key} {} {} {} {} {} {} {}",
                option(l.head),
                option(l.tail),
                option(l.cursor),
                l.total,
                l.count,
                queue,
                priority
            ));
        }
    }
    if b.users.is_large() {
        out.push("W".into())
    }
    for (&who, u) in &b.users {
        out.push(format!(
            "U {} {} {} {}",
            name(who),
            list(&u.active),
            list(&u.reduce),
            u.triggers.is_large() as u8
        ));
        for (id, t) in &u.triggers {
            let (normal, tail) = match t {
                Trigger::Normal(_, v) => (1, format!("{} {} {}", v.price, v.mode, v.stop as u8)),
                Trigger::Trailing(_, v) => (
                    0,
                    format!("{} {} {} {}", v.absolute, v.delta, v.activation, v.best),
                ),
            };
            out.push(format!(
                "T {} {id} {normal} {} {tail}",
                name(who),
                encode_core(t.core())
            ));
        }
    }
    for (&who, c) in &b.clients {
        out.push(format!(
            "C {} {} {}",
            name(who),
            list(c.by_client.iter().map(|(k, id)| format!("{}:{id}", hex(k)))),
            list(c.by_oid.iter().map(|(id, k)| format!("{}:{id}", hex(k))))
        ));
    }
    out.join("\n")
}
fn emit_row(row: &Row, lines: &mut Vec<String>) {
    lines.push(format!(
        "D {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}",
        hex(row.coin.as_bytes()),
        hex(row.condition.as_bytes()),
        hex(row.name.as_bytes()),
        row.price.to_bits(),
        row.size.to_bits(),
        row.id,
        row.time,
        row.stop.to_bits(),
        row.original.to_bits(),
        row.side as u8,
        row.active as u8,
        row.position as u8,
        row.reduce as u8,
        encode_client(row.client),
        row.tif,
        row.children.len()
    ));
    for c in &row.children {
        emit_row(c, lines)
    }
}
fn emit<const N: usize>(events: &[Event<N>], lines: &mut Vec<String>) {
    for e in events {
        match e {
            Event::Level(c) => {
                assert!(matches!(c.action, Action::Remove));
                lines.push(format!(
                    "E 2 3 {} {} {} {} {}",
                    c.price,
                    c.asset,
                    c.oid,
                    name(c.owner),
                    c.side as u8
                ))
            }
            Event::Closed(c) => {
                lines.push(format!(
                    "E 3 {} {} {} {} {} {} {}",
                    c.marker,
                    c.clock[0],
                    c.clock[1],
                    c.clock[2],
                    name(c.owner),
                    c.reason,
                    encode_builder(&c.builder)
                ));
                emit_row(&c.row, lines);
            }
            Event::Other(_) => unreachable!(),
        }
    }
}

struct Observer<'a> {
    fail: &'a str,
    spot: bool,
    calls: Vec<String>,
}
impl Accounting for Observer<'_> {
    fn removed(&mut self, u: User, a: usize, k: u64, spot: bool) {
        assert_eq!(spot, self.spot);
        self.calls.push(format!("count {} {a} {k}", name(u)));
        if self.fail == "count" {
            panic!("count")
        }
    }
    fn release(&mut self, u: User, a: usize, side: bool, price: u64, qty: u64, spot: bool) {
        assert_eq!(spot, self.spot);
        self.calls.push(format!(
            "release {} {a} {} {price} {qty}",
            name(u),
            side as u8
        ));
        if self.fail == "release" {
            panic!("release")
        }
    }
    fn underflow(&mut self) {
        self.calls.push("underflow".into());
        self.level_phase("underflow")
    }
    fn level_phase(&mut self, at: &'static str) {
        if self.fail == at {
            std::panic::panic_any(at)
        }
    }
    fn grow(&mut self, i: usize) {
        match (self.fail, i) {
            ("grow", 0) => panic!("grow"),
            ("close", 1) => panic!("close"),
            _ => {}
        }
    }
}
fn run(text: &str) -> String {
    let (header, raw) = text.split_once('\n').unwrap();
    let x: Vec<_> = header.split_whitespace().collect();
    let spot = flag(x[2]);
    let mut b = decode(raw);
    assert_eq!(encode(&b), raw, "initial snapshot {header}");
    let mut observer = Observer {
        fail: x[6],
        spot,
        calls: vec![],
    };
    let house = House {
        market: Market {
            symbol: "ABC".into(),
            size_decimals: 2,
            quote_decimals: 6,
        },
        other: [0; 0x510 - size_of::<Market>()],
    };
    let mut ctx = Context {
        before: [0; 96],
        clock: std::array::from_fn(|i| number(x[7 + i])),
        pad: [0; 36],
        spot: Market {
            symbol: "PURR/USDC".into(),
            size_decimals: 2,
            quote_decimals: 8,
        },
        middle: [0; 0x7c0 - 0x90 - size_of::<Market>()],
        houses: vec![house],
        after: [0; 0xa58 - 0x7d8],
        window: 120.,
        observer: &mut observer,
    };
    let id = number(x[3]);
    let u = user(x[4]);
    let reason = number(x[5]);
    let capacity = number(x[10]);
    let (mut small, mut large) = (Vec::with_capacity(capacity), Vec::with_capacity(capacity));
    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        if spot {
            cancel_spot(&mut b, id, u, &mut ctx, &mut large, reason)
        } else {
            cancel_perp(&mut b, id, &u, &mut ctx, &mut small, reason)
        }
    }));
    let status = match result {
        Ok(true) => "1",
        Ok(false) => "0",
        Err(p) => {
            let s = p
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| p.downcast_ref::<String>().map(String::as_str))
                .unwrap();
            match s.split(':').next().unwrap() {
                "drop" => "drop",
                "remove" => "remove",
                "age" => "age",
                "underflow" => "underflow",
                "count" => "count",
                "release" => "release",
                "close" => "close",
                "grow" => "grow",
                "price" => "price",
                "group" => "group",
                "prev" => "prev",
                "next" => "next",
                _ => panic!("unexpected panic for {header}: {s}"),
            }
        }
    };
    let mut lines = vec![format!("result {status}")];
    lines.extend(observer.calls);
    emit(&small, &mut lines);
    emit(&large, &mut lines);
    lines.push(encode(&b));
    lines.join("\n")
}

const INPUT: &str = include_str!("vectors.txt");
#[test]
fn replay_both_markets() {
    let mut n = 0;
    let mut misses = 0;
    for case in INPUT.split_terminator("\nend\n") {
        let (before, expected) = case.split_once("\nexpected\n").unwrap();
        let actual = run(before);
        if actual != expected {
            eprintln!(
                "{}\nexpected\n{expected}\nactual\n{actual}",
                before.lines().next().unwrap()
            );
            misses += 1;
        }
        n += 1;
    }
    println!("{n} #115 cancel cases, {misses} differences");
    assert_eq!((n, misses), (269, 0));
}
