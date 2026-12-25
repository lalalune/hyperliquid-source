//! The runs of #115's `0x2c53550` and `0x2c55040` in RE-004-i3908-quote-token-cancels, each as a
//! signed `disableQuoteToken` or `freezeUser` on the state that the target had before the call.
use super::*;
use crate::quote_tokens::QuoteTokenState;
use crate::spot_deployment::SpotMarketInputs;
use crate::spot_pairs::{PairBook, PairToken, SpotPair};
use action_wire::user::nested::SpotDeploy;
use clearinghouse::spot_clearinghouse::{SpotBalance, SpotClearinghouse, SpotTokenSpec};
use node115_assets::qtys::NoopOverflowSink;
use node115_assets::{Px, Side, Sz};
use node115_orderbook::tif_name_codec::Tif;
use node115_orderbook::{Book, BookKind, Books, OrderRecord, OrderRelations};
use std::collections::BTreeSet;

const RUNS: &str = include_str!("../../../../../research/work-items/RE-004-i3908-quote-token-cancels/target.txt");
/// Size and wei decimals, and the base and quote of each pair, as in `off_world.py`.
const TOKENS: [(u8, u8); 4] = [(8, 8), (2, 8), (2, 8), (1, 6)];
const PAIRS: [(usize, usize); 4] = [(1, 0), (2, 1), (2, 0), (3, 1)];

fn user(name: &str) -> Address {
    [name.as_bytes()[0]; 20]
}

fn name(user: &Address) -> char {
    user[0].into()
}

fn num(text: &str) -> u64 {
    text.parse().unwrap()
}

fn row(text: &str, side: Side, px: u64) -> OrderRecord {
    let f: Vec<_> = text.split(',').collect();
    assert_eq!([f[4], f[5], f[6], f[7], f[10]], ["0", "-", "2", "0", "0"]);
    OrderRecord {
        oid: num(f[0]),
        user: user(f[1]),
        side,
        limit_px: Px(px),
        sz: Sz(num(f[2])),
        orig_sz: Sz(num(f[3])),
        reduce_only: false,
        timestamp: num(f[8]),
        tif: Some(Tif::Gtc),
        cloid: (f[9] != "-").then(|| u128::from_str_radix(f[9], 16).unwrap().to_be_bytes()),
        prev: None,
        next: None,
        peer_oid: None,
        parent_oid: None,
        child_oids: vec![],
        builder: None,
    }
}

/// Lines of `World.view` without what `hl-node` does not have: the next order ID, and the
/// `owners` line, of which [`owners`] takes care.
fn comparable<'a>(lines: impl Iterator<Item = &'a str>) -> BTreeSet<String> {
    let line = |line: &str| {
        let f: Vec<_> = line.split(' ').collect();
        match f[..] {
            ["pair", pair, "book", _next, px, total] => Some(format!("pair {pair} book {px} {total}")),
            ["pair", _, "owners", _] | ["orders", _, "0"] => None,
            _ => Some(line.to_owned()),
        }
    };
    lines.filter_map(line).collect()
}

fn view(ledgers: &Ledgers) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for pair in 0..PAIRS.len() {
        let book = ledgers.books.get(&(10_000 + pair as u32)).unwrap();
        out.insert(format!("pair {pair} book {} {}", book.last_trade_px().map_or(0, |px| px.0), book.total_sz().0));
        let id = |oid: Option<u64>| oid.map_or("-".into(), |oid| oid.to_string());
        let mut levels: Vec<((Side, u64), Vec<&OrderRecord>)> = Vec::new();
        for order in book.open_orders() {
            let key = (order.side, order.limit_px.0);
            match levels.last_mut() {
                Some((last, orders)) if *last == key => orders.push(order),
                _ => levels.push((key, vec![order])),
            }
            if order.peer_oid.is_some() || order.parent_oid.is_some() || !order.child_oids.is_empty() {
                let children: Vec<_> = order.child_oids.iter().map(u64::to_string).collect();
                let children = if children.is_empty() { "-".into() } else { children.join(",") };
                let (parent, peer) = (id(order.parent_oid), id(order.peer_oid));
                out.insert(format!("pair {pair} links {} {parent} {peer} {children}", order.oid));
            }
        }
        for ((side, px), orders) in levels {
            let rows = orders.iter().map(|order| {
                let cloid = order.cloid.map_or("-".into(), |id| format!("{:032x}", u128::from_be_bytes(id)));
                let (oid, who, at) = (order.oid, name(&order.user), order.timestamp);
                format!("{oid},{who},{},{},0,-,2,0,{at},{cloid},0", order.sz.0, order.orig_sz.0)
            });
            let total: u64 = orders.iter().map(|order| order.sz.0).sum();
            let rows = rows.collect::<Vec<_>>().join(" ");
            out.insert(format!("pair {pair} level {} {px} {total} {} {rows}", side as u8, orders.len()));
        }
        for ((who, cloid), oid) in book.cloid_entries() {
            out.insert(format!("pair {pair} client {} {:032x} {oid}", name(&who), u128::from_be_bytes(cloid)));
        }
    }
    let quotes = ledgers.quote_tokens.as_ref().unwrap();
    let status: Vec<_> = quotes.status.iter().map(|(token, status)| format!("{token}={status}")).collect();
    out.insert(format!("status {}", status.join(" ")));
    let market = ledgers.deployment.as_ref().unwrap().spot_market.as_ref().unwrap();
    for (token, users) in &market.frozen {
        let users: Vec<_> = users.iter().map(|user| name(user).to_string()).collect();
        let users = if users.is_empty() { "-".into() } else { users.join(",") };
        out.insert(format!("frozen {token} {users}"));
    }
    for (who, rows) in &ledgers.spot.user_states {
        for (token, row) in rows {
            out.insert(format!("balance {} {token} {} {} {}", name(who), row.total, row.hold, row.entry_ntl));
        }
    }
    out
}

/// Who has a row in the user map of each book.
fn owners<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<BTreeSet<Address>> {
    let list = |line: &'a str| line.split_once(" owners ").map(|(_, users)| users);
    lines.filter_map(list).map(|users| users.split(',').filter(|&name| name != "-").map(user).collect()).collect()
}

fn load(ledgers: &mut Ledgers, lines: &[&str]) {
    let mut spot = SpotClearinghouse::default();
    let mut market = SpotMarketInputs::default();
    let mut quotes = QuoteTokenState::default();
    for (token, (sz_decimals, wei_decimals)) in TOKENS.into_iter().enumerate() {
        let name = ["USDC", "AQ", "BQ", "CQ"][token].into();
        spot.tokens.push(SpotTokenSpec { name, sz_decimals, wei_decimals });
        let listed = (0..PAIRS.len()).filter(|&pair| PAIRS[pair].0 == token).collect();
        market.pairs.tokens.push(PairToken { listed, deployer: Some(OWNER), deployer_trading_fee_share: 0 });
    }
    for (spot, (base, quote)) in PAIRS.into_iter().enumerate() {
        market.pairs.pairs.push(SpotPair { base, quote, registered: crate::sub_accounts::moment(0).unwrap() });
        market.pairs.books.push(PairBook { spot, px: 1 });
    }
    let mut orders = vec![Vec::new(); PAIRS.len()];
    let mut last = [None; PAIRS.len()];
    ledgers.perps.open_orders_mut().clear();
    for f in lines.iter().map(|line| line.split(' ').collect::<Vec<_>>()) {
        match f[..] {
            ["pair", pair, "book", _, px, _] => last[num(pair) as usize] = (px != "0").then(|| Px(num(px))),
            ["pair", pair, "level", side, px, _, _, ref rows @ ..] => {
                let side = if side == "0" { Side::Bid } else { Side::Ask };
                orders[num(pair) as usize].extend(rows.iter().map(|text| row(text, side, num(px))));
            }
            ["orders", who, count] => {
                ledgers.perps.open_orders_mut().insert(user(who), num(count));
            }
            ["balance", who, token, total, hold, entry] => {
                let row = SpotBalance { total: num(total), hold: num(hold), entry_ntl: num(entry) };
                spot.user_states.entry(user(who)).or_default().insert(num(token) as usize, row);
            }
            ["status", ref rows @ ..] => {
                let rows = rows.iter().map(|row| row.split_once('=').unwrap());
                quotes.status = rows.map(|(token, status)| (num(token) as usize, num(status) as u8)).collect();
            }
            ["frozen", token, users] => {
                let users = users.split(',').filter(|&name| name != "-").map(user).collect();
                market.frozen.insert(num(token) as usize, users);
            }
            ["pair", _, "links" | "client" | "owners", ..] => {}
            _ => panic!("{f:?}"),
        }
    }
    ledgers.books = Books::new();
    for (pair, orders) in orders.into_iter().enumerate() {
        let book = Book::from_open_orders(BookKind::Spot, last[pair], orders, &mut NoopOverflowSink).unwrap();
        *ledgers.books.entry_or_default(10_000 + pair as u32) = book;
    }
    for line in lines.iter().filter_map(|line| line.strip_prefix("pair ")) {
        let f: Vec<_> = line.split(' ').collect();
        let [pair, "links", oid, parent, peer, children] = f[..] else { continue };
        let book = ledgers.books.get_mut(&(10_000 + num(pair) as u32)).unwrap();
        let who = book.get_order(num(oid)).unwrap().user;
        let order = book.find_order_mut(&who, num(oid)).unwrap();
        let id = |text: &str| text.parse().ok();
        (order.parent_oid, order.peer_oid) = (id(parent), id(peer));
        order.child_oids = children.split(',').filter_map(id).collect();
    }
    ledgers.spot = spot;
    ledgers.quote_tokens = Some(quotes);
    ledgers.deployment.as_mut().unwrap().spot_market = Some(market);
}

#[test]
fn a_disabled_quote_token_and_a_freeze_cancel_as_115() {
    let home = Home::new("quote-token-cancels");
    let mut node = home.engine();
    let mut ms = START;
    let (mut disabled, mut frozen, mut cancelled) = (0, 0, 0);
    for run in RUNS.split("> ").filter(|run| run.contains("\nbefore ")) {
        let (head, body) = run.split_once('\n').unwrap();
        let (title, op) = head.split_once(": ").unwrap();
        let state = |prefix| body.lines().filter_map(move |line| line.strip_prefix(prefix));
        load(&mut node.ledgers, &state("before ").collect::<Vec<_>>());
        assert_eq!(view(&node.ledgers), comparable(state("before ").filter(|line| !line.starts_with("orders"))), "{title}");

        let op: Vec<_> = op.split(' ').collect();
        let token = num(op[1]);
        let action = match op[0] {
            "disable" => SpotDeploy::DisableQuoteToken { token },
            _ => SpotDeploy::FreezeUser { token, user: user(op[2]), freeze: true },
        };
        ms += 1;
        let block = block(&mut node, OWNER, ms, &spot_wire(action));
        let root = node.apply_block(block).unwrap();
        assert_eq!(root, node.compute_state_root().unwrap(), "{title}");
        let reply = body.lines().find_map(|line| line.strip_prefix("reply ")).unwrap();
        let tag = u16::from_str_radix(&reply.split(' ').nth(1).unwrap()[2..], 16).unwrap();
        let expected = if tag == 0x1a2 { Applied } else { Rejected(tag) };
        assert_eq!(node.last_action_results(), &[expected], "{title}");

        let ledgers = &mut node.ledgers;
        assert_eq!(view(ledgers), comparable(state("after ").filter(|line| !line.starts_with("orders"))), "{title}");
        for (who, count) in state("after orders ").map(|line| line.split_once(' ').unwrap()) {
            let now = ledgers.perps.open_orders_mut().get(&user(who)).copied().unwrap_or(0);
            assert_eq!(now, num(count), "{title}: {who}");
            cancelled += u64::from(state("before orders ").all(|line| line != format!("{who} {count}")));
        }
        if op[0] == "disable" && tag == 0x1a2 {
            disabled += 1;
            // hl-node drops the rows of those who only had an order once with the book of the pair.
            for (pair, owners) in owners(state("after ")).iter().enumerate().filter(|&(pair, _)| PAIRS[pair].1 == 1) {
                assert!(owners.is_empty());
                let book = ledgers.books.get(&(10_000 + pair as u32)).unwrap();
                assert!(["A", "B", "C"].iter().all(|who| !book.has_owner(&user(who))), "{title}");
            }
        } else if op[0] == "freeze" {
            frozen += 1;
        }
        assert_eq!(Ledgers::decode(CHAIN, &ledgers.encode()).map(|again| view(&again)), Ok(view(ledgers)), "{title}");
    }
    assert_eq!((disabled, frozen, cancelled), (23, 22, 68));
}
