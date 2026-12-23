//! #115 bounded counter and one-level priority model for the large-engine fixtures.
//! Orders here are admitted, have no children and all trade at one price.
//! No time passes. Only the two observed removal tags are used.
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::{Entry, L1Map};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::io::{self, BufRead};

type User = [u8; 20];

#[derive(Default)]
struct Counters {
    users: BTreeMap<User, u64>,
    selected: L1Map<User, u64>,
    total: u64,
    pending: L1Map<User, BTreeSet<(u64, u64)>>,
}

impl Counters {
    fn add(&mut self, who: User, code: u64) {
        let n = self.users.entry(who).or_default();
        *n = n.saturating_add(1);
        if code == 10 {
            self.total = self.total.saturating_add(1);
            let n = self.selected.entry(who).or_default();
            *n = n.saturating_add(1);
        }
    }

    fn remove(&mut self, who: User, code: u64, tag: u64, key: u64) {
        let n = self.users.entry(who).or_default();
        *n = n.saturating_sub(1);
        if code == 10 {
            self.total = self.total.saturating_sub(1);
            if let Entry::Occupied(mut e) = self.selected.entry(who) {
                let n = e.get().saturating_sub(1);
                if n == 0 {
                    e.remove_entry();
                } else {
                    e.insert(n);
                }
            }
        }
        self.pending.entry(who).or_default().insert((tag, key));
    }

    fn snapshot(&self, out: &mut String) {
        write!(out, " total={} users", self.total).unwrap();
        for (who, n) in &self.users {
            write!(out, " {}={}", who[19], n).unwrap();
        }
        write!(out, " selected{}", self.selected.is_large() as u8).unwrap();
        for (who, n) in &self.selected {
            write!(out, " {}={}", who[19], n).unwrap();
        }
        write!(out, " pending{}", self.pending.is_large() as u8).unwrap();
        for (who, keys) in &self.pending {
            for (tag, key) in keys {
                write!(out, " {}={}/{}", who[19], tag, key).unwrap();
            }
        }
    }
}

struct Rest {
    who: User,
    side: u64,
    qty: u64,
    oid: u64,
    bid: u64,
    code: u64,
}

#[derive(Default)]
struct Book {
    counters: Counters,
    issued: u64,
    fifo: Vec<Rest>,
}

impl Book {
    fn submit(&mut self, mut order: Rest, tag: u64, out: &mut String) {
        self.issued += 1;
        write!(out, "oid={} fills", order.oid).unwrap();
        while order.qty != 0 && self.fifo.first().is_some_and(|m| m.side != order.side) {
            let maker = &mut self.fifo[0];
            assert_ne!(maker.who, order.who);
            let qty = order.qty.min(maker.qty);
            let (bid, ask) = if maker.side == 0 {
                (maker.oid, order.oid)
            } else {
                (order.oid, maker.oid)
            };
            write!(out, " {bid}/{ask}={qty}").unwrap();
            order.qty -= qty;
            maker.qty -= qty;
            if maker.qty == 0 {
                self.counters.remove(maker.who, maker.code, tag, 0);
                self.fifo.remove(0);
            }
        }
        write!(out, " rests={}", (order.qty != 0) as u8).unwrap();
        if order.qty != 0 {
            self.counters.add(order.who, order.code);
            let before = self.fifo.partition_point(|m| m.bid >= order.bid);
            let next = self.fifo.get(before).map_or(0, |n| n.oid);
            write!(out, " before={next}").unwrap();
            self.fifo.insert(before, order);
        }
        write!(out, " queue").unwrap();
        for m in &self.fifo {
            write!(
                out,
                " {}={}/{}/{}/{}",
                m.oid, m.who[19], m.qty, m.bid, m.code
            )
            .unwrap();
        }
    }
}

fn main() {
    let mut book = Book::default();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        if line == "reset" {
            book = Book::default();
            continue;
        }
        let mut parts = line.split_whitespace();
        let op = parts.next().unwrap();
        let mut nums = parts.map(|n| n.parse::<u64>().unwrap());
        let mut who = [17; 20];
        who[19] = u8::try_from(nums.next().unwrap()).unwrap();
        let code = nums.next().unwrap();
        let mut out = String::new();
        match op {
            "seed" => {
                let n = book.counters.users.get_mut(&who).unwrap();
                *n = code;
                book.counters.total = code;
                *book.counters.selected.get_mut(&who).unwrap() = code;
            }
            "add" => book.counters.add(who, code),
            "remove" => book
                .counters
                .remove(who, code, nums.next().unwrap(), nums.next().unwrap()),
            "order" => {
                // Direct placement fixtures use A, B and C from the exchange harness.
                let who = [who[19]; 20];
                let tag = nums.next().unwrap();
                let order = Rest {
                    who,
                    code,
                    side: nums.next().unwrap(),
                    qty: nums.next().unwrap(),
                    bid: nums.next().unwrap(),
                    oid: 100 + book.issued,
                };
                book.submit(order, tag, &mut out);
            }
            _ => panic!("bad operation"),
        }
        assert_eq!(nums.next(), None);
        book.counters.snapshot(&mut out);
        println!("{out}");
    }
}
