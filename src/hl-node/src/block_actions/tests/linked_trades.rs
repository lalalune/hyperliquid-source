// SPDX-License-Identifier: MIT
//! RE-010 #3919. Trades, changes and cancels of `hl-node` with linked orders, compared with the
//! whole calls of the target in RE-010-i3919-linked-trades.
use super::begin_block_active::{market, number, state, target, user};
use super::*;

const VECTORS: &str = include_str!("../../../../exchange/tests/data/linked_trades_115.tsv");
const NOW: u64 = 1_704_067_225_000;

fn links(ledgers: &Ledgers) -> Vec<String> {
    let mut out = vec![];
    for order in ledgers.books.get(&0).unwrap().open_orders() {
        if order.parent_oid.is_some() || order.peer_oid.is_some() || !order.child_oids.is_empty() {
            let option = |oid: Option<u64>| oid.map_or("-".into(), |oid| oid.to_string());
            let children: Vec<_> = order.child_oids.iter().map(u64::to_string).collect();
            let children = if children.is_empty() { "-".into() } else { children.join(",") };
            out.push(format!("links {} {} {} {children}", order.oid, option(order.parent_oid), option(order.peer_oid)));
        }
    }
    out.sort();
    out
}

fn limit(f: &[&str]) -> Order {
    Order {
        asset: 0,
        is_buy: f[0] == "0",
        price: Quantity::from_atoms(number(f[1]) * 10_000).unwrap(),
        size: Quantity::from_atoms(number(f[2]) * 1_000_000).unwrap(),
        reduce_only: f[4] == "1",
        order_type: OrderType::Limit(match f[3] {
            "0" => TimeInForce::Alo,
            "1" => TimeInForce::Ioc,
            _ => TimeInForce::Gtc,
        }),
        cloid: None,
    }
}

/// The reply of one operation in the words of the vectors.
fn run(ledgers: &mut Ledgers, time: u64, op: &str) -> String {
    let f: Vec<_> = op.split(' ').collect();
    let id = |text| OrderId::Numeric(number(text));
    let step = match f[0] {
        "place" => Step::Order(perp_ledger::batch(&[limit(&f[2..])], Grouping::Na, false).unwrap()),
        "modify" => {
            let row = Modification { oid: id(f[2]), order: limit(&f[3..]) };
            Step::Modify(modify::Request::new(&[row], f[9] == "1", true).unwrap())
        }
        _ => Step::Cancel(vec![(0, id(f[2]))]),
    };
    match (f[0], at(ledgers, time, vec![(user(f[1]), time, step)]).remove(0)) {
        ("place", ActionResult::Placed(rows)) => match &rows[0] {
            Ok(oid) => format!("reply ok {oid}"),
            Err(OrderError::PerpMinimum { external: 0, limit_bits }) => format!("reply error 1 {limit_bits:x}"),
            Err(error) => panic!("{op}: {error:?}"),
        },
        ("modify", ActionResult::Placed(rows)) => {
            format!("reply modify {:#x}", rows[0].as_ref().map_or_else(|error| error.status().unwrap(), |_| 0x1a2))
        }
        ("cancel", ActionResult::Cancelled(rows)) => format!("reply cancel {}", if rows[0].is_ok() { 2 } else { 0 }),
        (_, other) => panic!("{op}: {other:?}"),
    }
}

fn differences(text: &str) -> (usize, Vec<String>) {
    let (mut compared, mut failed) = (0, vec![]);
    // Trigger orders are kept without links here.
    let plain = |scenario: &&str| !scenario.starts_with("stored");
    for scenario in text.split("scenario ").skip(1).filter(plain) {
        let mut ops = scenario.split("\n> ");
        let head: Vec<_> = ops.next().unwrap().split(' ').collect();
        let (users, cash) = (head[1], head[2].trim().parse().unwrap());
        let mut ledgers = market(users, cash);
        for (index, block) in ops.enumerate() {
            let lines: Vec<_> = block.lines().collect();
            let f: Vec<_> = lines[0].split(' ').collect();
            if let "peer" | "child" = f[0] {
                let ids: Vec<_> = f[1..].iter().copied().map(number).collect();
                let book = ledgers.books.get_mut(&0).unwrap();
                let owner = book.get_order(ids[0]).unwrap().user;
                link_orders(book, &owner, f[0], &ids);
                continue;
            }
            let reply = run(&mut ledgers, NOW + index as u64, lines[0]);
            ledgers = Ledgers::decode(ChainName::Testnet, &ledgers.encode()).unwrap();
            let (mut ours, mut theirs) = (state(&ledgers, users, cash), target(&lines));
            ours.retain(|line| !line.starts_with("samples"));
            ours.extend(links(&ledgers));
            theirs.extend(lines.iter().filter(|line| line.starts_with("links")).map(|line| line.to_string()));
            // The target keeps a row of a reserved margin that is zero, the ledger does not.
            let zero = |line: &String| line.starts_with("index") && line.ends_with(" 0");
            ours.retain(|line| !zero(line));
            theirs.retain(|line| !zero(line));
            compared += 1;
            if !lines[1].starts_with(&reply) || ours != theirs {
                failed.push(format!("{}: {}\n{reply} {ours:#?}\n{} {theirs:#?}", head[0], lines[0], lines[1]));
            }
        }
    }
    (compared, failed)
}

#[test]
fn linked_orders_trade_as_in_the_target() {
    let (compared, failed) = differences(VECTORS);
    assert!(failed.is_empty(), "{} of {compared}\n{}", failed.len(), failed.join("\n"));
    assert_eq!(compared, 181);
}

/// Each edit of the vectors changes the result of one operation or more.
#[test]
fn an_edited_vector_is_detected() {
    for (from, to) in [
        ("peer 100 101", "peer 100 104"),
        ("links 102 - 103 -", "links 102 100 103 -"),
        ("links 107 - - 102,103", "links 107 - - 102"),
        ("reply modify 0x3c", "reply modify 0x3d"),
    ] {
        assert!(VECTORS.contains(from), "{from}");
        assert!(!differences(&VECTORS.replacen(from, to, 1)).1.is_empty(), "{from}");
    }
}
