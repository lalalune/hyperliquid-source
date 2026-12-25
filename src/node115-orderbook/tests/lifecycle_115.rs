//! RE-006 #3915. Book operations and risk callbacks against Linux #115
//! a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
//! Regenerate with research/work-items/RE-006-i3915-lifecycle/replay_lifecycle.py.
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write;

use node115_assets::{Px, Side, Sz, Szi, qtys::RecordingOverflowSink};
use node115_fees::UserAddress;
use node115_orderbook::{
    Book, BookRiskOracle, CancelError, InsertError, InsertOrderRequest, InsertOutcome, ModifyError,
    ModifyOrderRequest, OrderStatus, RestingCancelReason, UnboundedRiskOracle, slab::OrderBuilder,
    tif_name_codec::Tif,
};

const VECTORS: &str = include_str!("../../../research/work-items/RE-006-i3915-lifecycle/book.tsv");
const USERS: [u8; 5] = [0x91, 0x23, 0x57, 0x42, 0x05];

fn who(c: &str) -> UserAddress {
    [USERS["ABCDE".find(c).unwrap()]; 20]
}

fn name(address: UserAddress) -> char {
    let n = USERS.iter().position(|&b| address == [b; 20]).unwrap();
    (b'A' + n as u8) as char
}

fn client(cloid: Option<[u8; 16]>) -> String {
    cloid.map_or_else(
        || "-".to_string(),
        |c| format!("{:032x}", u128::from_be_bytes(c)),
    )
}

// Only pass in the observed risk returns. Validate the operands and order of
// every query, including the quantity being compared after a maker clip.
#[derive(Default)]
struct Oracle {
    queries: RefCell<VecDeque<String>>,
    positions: UnboundedRiskOracle,
    fills: Vec<(UserAddress, UserAddress, Side, Px, Sz)>,
}

impl Oracle {
    fn query(&self, args: String) -> u64 {
        let row = self
            .queries
            .borrow_mut()
            .pop_front()
            .expect("unexpected risk query");
        let (operands, reply) = row.rsplit_once(' ').unwrap();
        assert_eq!(args, operands);
        reply.parse().unwrap()
    }
}

impl BookRiskOracle for Oracle {
    fn signed_position(&self, user: &UserAddress) -> Szi {
        self.positions.signed_position(user)
    }

    fn max_trade_sz(
        &self,
        user: &UserAddress,
        side: Side,
        px: Px,
        wanted: Sz,
        builder: Option<&OrderBuilder>,
    ) -> Sz {
        assert!(builder.is_none());
        Sz(self.query(format!(
            "max {} {} {} {}",
            name(*user),
            side.as_u8(),
            px.0,
            wanted.0
        )))
    }

    fn reserve_resting(&mut self, req: &InsertOrderRequest, remaining: Sz) -> bool {
        let code = self.query(format!(
            "reserve {} {} {} {} {} {}",
            name(req.user),
            req.side.as_u8(),
            req.limit_px.0,
            remaining.0,
            req.sz.0,
            u8::from(req.reduce_only)
        ));
        match code {
            27 => true,
            3 => false,
            _ => panic!("unobserved reserve code {code}"),
        }
    }

    fn on_fill(&mut self, taker: &UserAddress, maker: &UserAddress, side: Side, px: Px, sz: Sz) {
        assert_eq!(
            self.queries.get_mut().pop_front().expect("unexpected fill"),
            format!(
                "settled {} {} {} {} {}",
                name(*taker),
                name(*maker),
                side.as_u8(),
                px.0,
                sz.0
            )
        );
        self.fills.push((*taker, *maker, side, px, sz));
        self.positions.on_fill(taker, maker, side, px, sz);
    }
}

fn order(oid: u64, user: UserAddress, now: u64, f: &[&str]) -> InsertOrderRequest {
    InsertOrderRequest {
        oid,
        user,
        side: Side::from_raw_byte(f[0].parse().unwrap()),
        limit_px: Px(f[1].parse().unwrap()),
        sz: Sz(f[2].parse().unwrap()),
        tif: [Tif::Alo, Tif::Ioc, Tif::Gtc][f[3].parse::<usize>().unwrap()],
        reduce_only: f[4] == "1",
        timestamp: now,
        cloid: (f[5] != "-").then(|| u128::from_str_radix(f[5], 16).unwrap().to_be_bytes()),
        builder: None,
    }
}

fn outcome(res: Result<InsertOutcome, InsertError>, risk: &Oracle) -> String {
    let mut text = String::new();
    let Ok(done) = res else {
        assert!(risk.fills.is_empty());
        return match res.unwrap_err() {
            InsertError::TakerLimit => "trade-reject".into(),
            InsertError::RestingLimit => "rest-reject".into(),
            InsertError::IocCancel => "ioc-reject".into(),
            InsertError::BadAloPx { bbo } => {
                let bits = |p: Option<Px>| (p.unwrap_or_default().0 as f64 / 10000.0).to_bits();
                format!("alo {} {}", bits(bbo.0), bits(bbo.1))
            }
            other => panic!("unobserved rejection {other:?}"),
        };
    };
    match done.status {
        OrderStatus::Filled => text.push_str("filled"),
        OrderStatus::Resting { oid, remaining } => {
            write!(text, "rest {oid} {}", remaining.0).unwrap()
        }
        OrderStatus::TakerLimit { filled, cancelled } => {
            write!(text, "trade-limit {} {}", filled.0, cancelled.0).unwrap()
        }
        OrderStatus::RestingLimit { filled, cancelled } => {
            write!(text, "rest-limit {} {}", filled.0, cancelled.0).unwrap()
        }
        OrderStatus::IocRemainderCancelled { filled, cancelled } => {
            write!(text, "ioc {} {}", filled.0, cancelled.0).unwrap()
        }
        other => panic!("unobserved status {other:?}"),
    }
    assert_eq!(risk.fills.len(), done.fills.len());
    for (f, args) in done.fills.iter().zip(&risk.fills) {
        assert_eq!(&(f.taker, f.maker, f.taker_side, f.px, f.sz), args);
        write!(
            text,
            "\nfill {} {} {} {} {} {} {}",
            name(f.taker),
            f.taker_oid,
            name(f.maker),
            f.maker_oid,
            f.taker_side.as_u8(),
            f.px.0,
            f.sz.0
        )
        .unwrap();
    }
    for (oid, reason) in done.cancelled_resting {
        let code = match reason {
            RestingCancelReason::InsufficientMargin => 5,
            RestingCancelReason::SelfTrade => 9,
            RestingCancelReason::ReduceOnly => 10,
        };
        write!(text, "\nremoved {oid} {code}").unwrap();
    }
    text
}

// Observe actual slab indices without exposing private storage. A probe added
// at a level's tail reports its predecessor. Successive probes at a fresh
// level expose the free chain up to the first fresh index. Only clones change.
fn slots(book: &Book, sink: &mut RecordingOverflowSink, samples: usize) -> String {
    let mut indices = BTreeMap::new();
    let mut probe = order(u64::MAX, who("A"), 0, &["0", "1", "1", "2", "0", "-"]);
    for side in [Side::Bid, Side::Ask] {
        for level in book.l2_levels(side, usize::MAX) {
            let mut view = book.clone();
            probe.side = side;
            probe.limit_px = level.px;
            view.append_resting(&probe, Sz(1), None, sink).unwrap();
            let rows: Vec<_> = book
                .open_orders()
                .into_iter()
                .filter(|o| o.side == side && o.limit_px == level.px)
                .collect();
            assert_eq!(rows.len() as u64, level.n_orders);
            let mut next = None;
            let mut index = view.get_order(probe.oid).unwrap().prev;
            for row in rows.into_iter().rev() {
                assert_eq!(row.next, next);
                assert!(indices.insert(index.unwrap(), row.oid).is_none());
                next = index;
                index = row.prev;
            }
            assert_eq!(index, None);
        }
    }
    let mut text = String::from("slots");
    for (i, oid) in &indices {
        write!(text, " {i}:{oid}").unwrap();
    }
    text.push_str("\nfree");
    let mut view = book.clone();
    probe.limit_px = Px(1);
    probe.side = Side::Bid;
    view.append_resting(&probe, Sz(1), None, sink).unwrap();
    assert!((1..64).contains(&samples));
    for _ in 0..samples {
        probe.oid -= 1;
        view.append_resting(&probe, Sz(1), None, sink).unwrap();
        let i = view.get_order(probe.oid).unwrap().prev.unwrap();
        assert!(indices.insert(i, probe.oid + 1).is_none());
        write!(text, " {i}").unwrap();
    }
    assert_eq!(
        indices.keys().copied().collect::<Vec<_>>(),
        (0..indices.len()).collect::<Vec<_>>()
    );
    text
}

fn describe(
    book: &Book,
    risk: &Oracle,
    sink: &mut RecordingOverflowSink,
    samples: usize,
) -> String {
    book.assert_not_crossed();
    let mut text = format!(
        "book {} {} {}\n{}",
        book.last_trade_px().unwrap_or_default().0,
        book.total_sz().0,
        book.total_open_orders(),
        slots(book, sink, samples)
    );
    let mut users: Vec<_> = USERS.map(|b| [b; 20]).into_iter().collect();
    users.sort_unstable();
    let mut saved = book.clone();
    let mut queues = BTreeMap::new();
    for user in &users {
        let ids = book.user_order_ids(user);
        assert_eq!(book.open_order_count(user), ids.len() as u64);
        let mut expected: Vec<_> = book
            .open_orders()
            .iter()
            .filter(|o| &o.user == user)
            .map(|o| o.oid)
            .collect();
        expected.sort_unstable();
        assert_eq!(ids, expected);
        queues.insert(*user, saved.take_reduce_only_orders(user));
    }
    for side in [Side::Bid, Side::Ask] {
        for l in book.l2_levels(side, usize::MAX) {
            write!(
                text,
                "\nlevel {} {} {} {}",
                side.as_u8(),
                l.px.0,
                l.sz.0,
                l.n_orders
            )
            .unwrap();
            for o in book
                .open_orders()
                .into_iter()
                .filter(|o| o.side == side && o.limit_px == l.px)
            {
                assert_eq!(book.get_order(o.oid), Some(o));
                let cap = queues[&o.user]
                    .iter()
                    .find(|(id, _)| *id == o.oid)
                    .and_then(|(_, v)| *v)
                    .map_or("-".into(), |v| v.0.to_string());
                let (tif, unspecified) = book.order_terms(o.oid).unwrap();
                write!(
                    text,
                    " {},{},{},{},{},{cap},{},{},{},{},{}",
                    o.oid,
                    name(o.user),
                    o.sz.0,
                    o.orig_sz.0,
                    u8::from(o.reduce_only),
                    tif.tag(),
                    u8::from(unspecified),
                    o.timestamp,
                    client(o.cloid),
                    book.order_priority(o.oid).unwrap_or(0)
                )
                .unwrap();
            }
        }
    }
    for ((u, id), oid) in book.cloid_entries() {
        write!(text, "\nclient {} {} {oid}", name(u), client(Some(id))).unwrap();
    }
    for (u, q) in queues {
        if !q.is_empty() {
            let ids = q
                .iter()
                .map(|(oid, _)| oid.to_string())
                .collect::<Vec<_>>()
                .join(",");
            write!(text, "\nreduce {} {ids}", name(u)).unwrap();
        }
    }
    text.push_str("\nowners");
    for u in users.into_iter().filter(|u| book.has_owner(u)) {
        write!(text, " {}", name(u)).unwrap();
    }
    text.push_str("\npositions");
    for b in USERS {
        write!(text, " {}", risk.signed_position(&[b; 20]).0).unwrap();
    }
    text
}
fn replay(vectors: &str) -> (usize, usize) {
    let (mut count, mut operations) = (0, 0);
    let mut lines = vectors.lines().peekable();
    while let Some(header) = lines.next() {
        assert!(header.starts_with("scenario "));
        count += 1;
        let mut book = Book::new();
        let mut risk = Oracle::default();
        let mut now = 25000;
        let sink = &mut RecordingOverflowSink::default();
        while let Some(op) = lines.next_if(|l| l.starts_with("> ")) {
            operations += 1;
            let words = op.split_whitespace().collect::<Vec<_>>();
            let oid = words[1].parse().unwrap();
            let f = &words[2..];
            while let Some(row) = lines.next_if(|l| {
                l.starts_with("max ") || l.starts_with("reserve ") || l.starts_with("settled ")
            }) {
                risk.queries.get_mut().push_back(row.into());
            }
            let mut expected = Vec::new();
            while let Some(row) =
                lines.next_if(|l| !l.starts_with("> ") && !l.starts_with("scenario "))
            {
                expected.push(row);
            }
            risk.fills.clear();
            if matches!(f[0], "clock" | "cash" | "position") {
                assert!(expected.is_empty() && risk.queries.get_mut().is_empty());
                if f[0] == "position" {
                    let account = who(f[1]);
                    assert_eq!(risk.signed_position(&account).0.abs(), 1000);
                    risk.positions
                        .positions
                        .insert(account, Szi(f[2].parse().unwrap()));
                } else if f[0] == "clock" {
                    now = f[1].parse::<u64>().unwrap() * 1000
                        + f[2].parse::<u64>().unwrap() / 1_000_000;
                }
                continue;
            }
            let user = who(f[1]);
            let reply = match f[0] {
                "place" => {
                    let req = order(oid, user, now, &f[2..]);
                    let res = book.insert_order(req, &mut risk, sink);
                    outcome(res, &risk)
                }
                "modify" => {
                    let new = order(oid, user, now, &f[3..]);
                    let old_oid = f[2].parse().unwrap();
                    let old = book.get_order(old_oid).cloned();
                    let req = ModifyOrderRequest {
                        old_oid,
                        new_oid: oid,
                        user,
                        new_side: new.side,
                        new_limit_px: new.limit_px,
                        new_sz: new.sz,
                        new_tif: new.tif,
                        new_reduce_only: new.reduce_only,
                        timestamp: now,
                        new_cloid: new.cloid,
                    };
                    match book.modify_order(req, &mut risk, sink) {
                        Err(ModifyError::Cancel(
                            CancelError::NotFound | CancelError::WrongOwner,
                        )) => "0x3b".into(),
                        Err(ModifyError::NotAllowed) => "0x3c".into(),
                        Err(ModifyError::Insert(e)) => format!("0x3d {}", outcome(Err(e), &risk)),
                        Ok((removed, done)) => {
                            assert_eq!(Some(removed), old);
                            format!("0x1a2 {}", outcome(Ok(done), &risk))
                        }
                        other => panic!("unexpected modify result {other:?}"),
                    }
                }
                "cancel" => {
                    let id = f[2].parse().unwrap();
                    let old = book.get_order(id).cloned();
                    match book.cancel_order(&user, id, sink) {
                        Ok(removed) => {
                            assert_eq!(Some(removed), old);
                            "cancel 2".into()
                        }
                        Err(CancelError::WrongOwner | CancelError::NotFound) => "cancel 0".into(),
                        other => panic!("unexpected cancel result {other:?}"),
                    }
                }
                "activate" => {
                    // No stored orders in these sequences. The packet also
                    // tests this through Exchange::activate_perp_stored.
                    assert_eq!(f[2], "777");
                    format!(
                        "activate missing {}",
                        if book.has_owner(&user) { 3 } else { 2 }
                    )
                }
                _ => panic!("unknown op {op}"),
            };
            assert!(
                risk.queries.get_mut().is_empty(),
                "{header} {op}: missed query"
            );
            let samples = expected
                .iter()
                .find(|s| s.starts_with("free "))
                .unwrap()
                .split_whitespace()
                .count()
                - 1;
            let actual = format!("reply {reply}\n{}", describe(&book, &risk, sink, samples));
            assert_eq!(actual, expected.join("\n"), "{header} {op}");
            assert!(sink.events.is_empty());
        }
    }
    (count, operations)
}

#[test]
fn book_follows_115_through_replace_match_and_reuse() {
    assert_eq!(replay(VECTORS), (18, 222));
}

#[test]
fn rejects_damaged_lifecycle_records() {
    for (row, corruption) in [
        ("free 0 4 3 1 5", "free 4 0 3 1 5"),
        ("reply 0x3c", "reply 0x3b"),
        (
            "reserve B 1 49995 50000 50500 0 3",
            "reserve B 1 49995 50000 50500 0 27",
        ),
        ("owners B A", "owners A"),
        ("settled B A 1 50000 500", "settled B A 1 50000 501"),
        ("position B -200", "position B -201"),
        (
            "removed 105 5\nremoved 103 10",
            "removed 103 10\nremoved 105 5",
        ),
        ("max B 0 50000 500 200", "max B 0 50000 499 200"),
        ("removed 101 5", "removed 101 9"),
        ("reduce B 103,104", "reduce B 104,103"),
    ] {
        let damaged = VECTORS.replacen(row, corruption, 1);
        assert_ne!(damaged, VECTORS);
        assert!(
            std::panic::catch_unwind(|| replay(&damaged)).is_err(),
            "{row}"
        );
    }
}
