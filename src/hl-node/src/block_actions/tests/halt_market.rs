//! RE-010 #3924. A halt of a main-DEX market in `hl-node` on the positions and
//! orders of the whole runs of 0x54c9c70 in RE-010-node115-halt-market-positions.
use super::begin_block_active::{market, number, state, target, user};
use super::*;

const VECTORS: &str = include_str!("../../../../exchange/tests/data/halt_market_115.tsv");
const NOW: u64 = 1_704_067_225_000;

fn scenarios() -> Vec<Vec<&'static str>> {
    let mut out: Vec<Vec<&str>> = vec![];
    for line in VECTORS.lines() {
        if line.starts_with("scenario ") {
            out.push(vec![]);
        }
        out.last_mut().unwrap().push(line);
    }
    out
}

/// The state after the operations, or `None` if one of them is not an order
/// that `hl-node` takes.
fn run(lines: &[&str]) -> Option<Ledgers> {
    let head: Vec<_> = lines[0].split(' ').collect();
    let mut ledgers = market(head[2], head[3].parse().unwrap());
    ledgers.books.entry_or_default(0);
    let mut nonce = NOW;
    for line in lines.iter().filter_map(|line| line.strip_prefix("> ")) {
        let f: Vec<_> = line.split(' ').collect();
        match f[0] {
            "day" => {}
            "place" => {
                if f[6] == "1" {
                    return None;
                }
                let cloid = (f[7] != "-").then(|| [u8::from_str_radix(&f[7][..2], 16).unwrap(); 16]);
                let row = order_with(f[2] == "0", number(f[3]), number(f[4]), cloid);
                at(&mut ledgers, NOW, vec![(user(f[1]), nonce, row)]);
                nonce += 1;
            }
            "mark" => ledgers.perps.markets[0].mark_px = number(f[1]),
            "halt" => {
                let now = crate::perp_ledger::exchange_time(NOW).unwrap();
                let Ledgers { perps, books, .. } = &mut ledgers;
                perps.with_exchange(books, |venue, _, _| venue.halt_market(0, now)).unwrap();
            }
            _ => return None,
        }
    }
    Some(ledgers)
}

/// The state lines of both. These runs have no samples of the premium.
fn compared(lines: &[&str]) -> Option<[Vec<String>; 2]> {
    let ledgers = run(lines)?;
    let head: Vec<_> = lines[0].split(' ').collect();
    let mut ours = state(&ledgers, head[2], head[3].parse().unwrap());
    ours.retain(|line| line != "samples 0 -");
    Some([ours, target(lines)])
}

#[test]
fn a_halt_closes_orders_and_positions_as_the_target_does() {
    let mut names = vec![];
    for lines in scenarios() {
        if let Some([ours, target]) = compared(&lines) {
            assert_eq!(ours, target, "{}", lines[0]);
            names.push(lines[0].split(' ').nth(1).unwrap());
        }
    }
    let expected = [
        "empty", "orders", "positions", "positions-higher-price", "positions-lower-price", "owners-with-orders",
        "client-numbers", "short-below-zero", "longs-at-price-1", "closed-before",
        "traded-then-rests", "twice",
    ];
    assert_eq!(names, expected);
}

#[test]
fn a_changed_price_of_the_halt_is_detected() {
    let mut lines = scenarios().into_iter().find(|l| l[0].contains(" positions-higher-price ")).unwrap();
    let at = lines.iter().position(|l| *l == "> mark 50100").unwrap();
    lines[at] = "> mark 50101";
    let [ours, target] = compared(&lines).unwrap();
    assert_ne!(ours, target);
}

/// What the trades of a halt leave, and what a halted market refuses.
#[test]
fn a_halted_market_takes_no_orders_after_a_restart() {
    let lines = scenarios().into_iter().find(|l| l[0].contains(" positions-higher-price ")).unwrap();
    let mut ledgers = run(&lines).unwrap();
    assert_eq!(ledgers.perps.halted, [0].into());
    let trading = ledgers.perps.trading.as_ref().unwrap();
    // In 0.01 USD: `A` opened 10 at 5 and closed them at 5.01, and the market closed 20.
    assert_eq!(trading.volume(&user("A")), 10_010);
    assert_eq!(trading.volume(&[0; 20]), 10_020);
    for who in ["A", "B", "C"] {
        assert!(trading.position(&user(who), 0).is_none_or(|held| (held.size, held.entry_value) == (0, 0)));
    }
    let bytes = ledgers.encode();
    ledgers = Ledgers::decode(ChainName::Testnet, &bytes).unwrap();
    assert_eq!(ledgers.encode(), bytes);
    let before = ledgers.perps.clone();
    let results = at(&mut ledgers, NOW, vec![(user("D"), NOW + 100, order(true, 50_000, 1_000))]);
    println!("{results:?}");
    assert!(!matches!(&results[..], [ActionResult::Placed(rows)] if rows[0].is_ok()), "{results:?}");
    assert_eq!(ledgers.perps.balances, before.balances);
}
