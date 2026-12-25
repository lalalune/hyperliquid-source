use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};

use super::*;

const CASES: &str = include_str!("../../../../research/work-items/RE-004-i3908-spot-pair-registration/cases.tsv");
const STATES: &str = include_str!("../../../../research/work-items/RE-004-i3908-spot-pair-registration/states.tsv");
const ARM_STATES: &str = include_str!("../../../../research/work-items/RE-004-i3908-quote-token-enable-arm/states.tsv");
const RESERVES: &str = include_str!("../../../../research/work-items/RE-004-i3908-quote-token-post-enable/reserves.tsv");

pub(crate) fn sections(text: &str) -> Vec<Vec<Vec<&str>>> {
    text.split("\n\n").map(|s| s.lines().skip(1).map(|l| l.split('\t').collect()).collect()).collect()
}

pub(crate) fn num<T: std::str::FromStr<Err: std::fmt::Debug>>(text: &str) -> T {
    text.parse().unwrap()
}

pub(crate) fn items(text: &str, by: char) -> impl Iterator<Item = &str> {
    text.split(by).filter(move |_| text != "-")
}

pub(crate) fn or_dash(parts: Vec<String>, by: &str) -> String {
    if parts.is_empty() { "-".into() } else { parts.join(by) }
}

pub(crate) fn address(hex: &str) -> Address {
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

pub(crate) fn moment(ms: u64) -> Moment {
    let day = i32::try_from(719_163 + ms / 86_400_000).unwrap();
    Moment::new(day, (ms / 1000 % 86_400) as u32, (ms % 1000 * 1_000_000) as u32).unwrap()
}

fn parse_value(text: &str) -> ReserveAccumulator {
    let f: Vec<&str> = text.split('/').collect();
    let hex = |s: &str| u64::from_str_radix(s, 16).unwrap();
    ReserveAccumulator {
        word_00: hex(f[0]),
        word_08: hex(f[1]),
        value_10: f64::from_bits(hex(f[2])),
        word_18: hex(f[3]),
        time_20: (f[4] != "none").then(|| std::array::from_fn(|i| u8::from_str_radix(&f[4][2 * i..2 * i + 2], 16).unwrap())),
        spot_30: num(f[5]),
        quantity_38: num(f[6]),
        value_40: f64::from_bits(hex(f[7])),
    }
}

fn show_value(v: &ReserveAccumulator) -> String {
    let time = v.time_20.map_or("none".to_string(), |t| t.iter().map(|b| format!("{b:02x}")).collect());
    let (c, d) = (v.value_10.to_bits(), v.value_40.to_bits());
    format!("{:x}/{:x}/{c:016x}/{:x}/{time}/{}/{}/{d:016x}", v.word_00, v.word_08, v.word_18, v.spot_30, v.quantity_38)
}

/// What a run left, as the packets write it: new pairs, listings and books, the auction, the
/// balances and the fees.
pub(crate) fn shown_after<'a>(
    before: &SpotPairs,
    pairs: &SpotPairs,
    spot: &SpotClearinghouse,
    now: Moment,
    last_price: &str,
    name_of: impl Fn(&Address) -> &'a str,
) -> [String; 6] {
    let new_pairs = &pairs.pairs[before.pairs.len()..];
    assert!(new_pairs.iter().all(|p| p.registered == now) && pairs.pairs.starts_with(&before.pairs));
    let shown = new_pairs.iter().map(|p| format!("{}/{}", p.base, p.quote)).collect();
    let listed = before.tokens.iter().zip(&pairs.tokens).enumerate().filter(|(_, (old, new))| old != new);
    let listed = listed.map(|(i, (old, new))| {
        let added: Vec<String> = new.listed[old.listed.len()..].iter().map(usize::to_string).collect();
        format!("{i}+{}", added.join("+"))
    });
    let books = pairs.books[before.books.len()..].iter().map(|b| format!("{}@{}", b.spot, b.px)).collect();
    // an open auction keeps the price word of the last sale, which hl-node does not store
    let auction = match &pairs.deploy_auction {
        None => "2/0".to_string(),
        Some(slot) => slot.paid.map_or(format!("0/{last_price}"), |paid| format!("1/{paid}")),
    };
    let users = spot.user_states.iter().map(|(who, rows)| {
        let rows: Vec<String> = rows.iter().map(|(t, b)| format!("{t}/{}/{}/{}", b.total, b.hold, b.entry_ntl)).collect();
        format!("{}:{}", name_of(who), rows.join(","))
    });
    let mut users: Vec<String> = users.collect();
    users.sort();
    let fees = spot.token_fees_collected.iter().map(|(t, v)| format!("{t}={v}")).collect();
    [or_dash(shown, ","), or_dash(listed.collect(), ","), or_dash(books, ","), auction, or_dash(users, ";"), or_dash(fees, ",")]
}

pub(crate) fn shown_event<'a>(fee: Option<&RegistrationFeeEvent>, name_of: impl Fn(&Address) -> &'a str) -> String {
    fee.map_or("-".into(), |e| {
        assert_eq!(e.users.len(), 1);
        format!("{}/{}/{:016x}", name_of(&e.users[0]), e.token_name, e.amount.to_bits())
    })
}

/// The deploy auction, a line of the packet's states.
pub(crate) fn auction(a: &[&str]) -> Option<Slot> {
    (a[1] != "2").then(|| Slot {
        paid: (a[1] == "1").then(|| num(a[2])),
        bucket_millis: num(a[3]),
        bucket_id: num(a[4]),
        start_price: num(a[5]),
        token: num(a[6]),
        floor: num(a[7]),
        ip: None,
    })
}

/// The balances of a wallet, `U:0/1/2/3;V:..`: per user token, total, hold and entry notional.
pub(crate) fn balances(text: &str, address_of: impl Fn(&str) -> Address) -> BTreeMap<Address, BTreeMap<usize, SpotBalance>> {
    let users = items(text, ';').map(|user| {
        let (who, rows) = user.split_once(':').unwrap();
        let rows = rows.split(',').map(|r| r.split('/').map(num).collect::<Vec<u64>>());
        let rows = rows.map(|w| (w[0] as usize, SpotBalance { total: w[1], hold: w[2], entry_ntl: w[3] })).collect();
        (address_of(who), rows)
    });
    users.collect()
}

/// Every run of #115's registration (RE-004-i3908-spot-pair-registration), through the
/// `registerSpot` guard, directly, and from the `enableQuoteToken` arm: hl-node must give the
/// same answer or panic, append and list the same pair, make the same book, charge the same
/// balance and fees, leave the same auction and write the same event and reserve accumulators.
#[test]
fn pairs_register_as_0x2c53850() {
    let st = sections(STATES);
    let by_name = |i: usize| -> BTreeMap<&str, Vec<&str>> { st[i].iter().map(|f| (f[0], f.clone())).collect() };
    let (senders, auctions, clocks) = (by_name(2), by_name(3), by_name(4));
    let (wallets, fee_maps, statuses, prices) = (by_name(5), by_name(6), by_name(7), by_name(8));
    let name_of = |who: &Address| *senders.iter().find(|(_, f)| address(f[1]) == *who).unwrap().0;
    let arm = sections(ARM_STATES);
    let mut arm_reserves = BTreeMap::<&str, BTreeMap<u64, ReserveAccumulator>>::new();
    for line in RESERVES.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        let map = arm_reserves.entry(f[0]).or_default();
        if f[2] != "-" {
            map.insert(num(f[2]), parse_value(f[3]));
        }
    }
    let head: Vec<&str> = CASES.lines().next().unwrap().split('\t').collect();
    let mut counts = BTreeMap::<String, usize>::new();
    for line in CASES.lines().skip(1) {
        let cells: Vec<&str> = line.split('\t').collect();
        let f = |name: &str| cells[head.iter().position(|h| *h == name).unwrap()];
        let context = cells[..12].join(" ");
        let is_arm = f("entry") == "arm";
        let (tokens, universe) = if is_arm { (&arm[0], &arm[1]) } else { (&st[0], &st[1]) };
        let empty = matches!(f("universe"), "genesis" | "renamed");
        let old_time = moment(0);
        let mut pairs = SpotPairs::default();
        let mut spot = SpotClearinghouse::default();
        for t in tokens {
            let name = if f("universe") == "renamed" && t[1] == "PURR" { "PURX" } else { t[1] };
            spot.tokens.push(SpotTokenSpec { name: name.into(), sz_decimals: num(t[2]), wei_decimals: num(t[3]) });
            let deployer = *t.last().unwrap();
            pairs.tokens.push(PairToken {
                listed: items(t[4], ',').filter(|_| !empty).map(num).collect(),
                deployer: (deployer != "-").then(|| address(senders[deployer][1])),
                deployer_trading_fee_share: 0,
            });
        }
        if !empty {
            pairs.pairs = universe.iter().map(|p| SpotPair { base: num(p[1]), quote: num(p[2]), registered: old_time }).collect();
        }
        pairs.books = (0..pairs.pairs.len()).map(|spot| PairBook { spot, px: 1 }).collect();
        if let Ok(count) = f("universe").parse::<usize>() {
            pairs.pairs.resize(count, SpotPair { base: 90_000, quote: 90_001, registered: old_time });
        }
        let a = &auctions[f("auction")];
        pairs.deploy_auction = auction(a);
        spot.user_states = balances(wallets[f("wallet")][1], |who| address(senders[who][1]));
        if !is_arm {
            let entries = items(fee_maps[f("fees")][1], ',').map(|e| e.split_once('=').unwrap());
            spot.token_fees_collected = entries.map(|(t, v)| (num(t), num(v))).collect();
        }
        let (base, quote): (usize, usize) = (num(f("base")), num(f("quote")));
        let mut quote_tokens = QuoteTokenState::default();
        if is_arm {
            quote_tokens.status.insert(quote, 0); // the arm has just enabled it
        } else {
            let entries = items(statuses[f("status")][1], ',').map(|e| e.split_once('=').unwrap());
            quote_tokens.status = entries.map(|(t, v)| (num(t), num(v))).collect();
        }
        let now = moment(num(clocks[f("clock")][1]));
        let sender = &senders[f("sender")];
        let by = Registrant { sender: address(sender[1]), validator: sender[2] == "1" };
        let before = pairs.clone();
        let mut reserves = if is_arm { arm_reserves[f("fees")].clone() } else { BTreeMap::new() };
        let old_reserves = reserves.clone();
        let result = match f("entry") {
            "spot" => pairs.register_spot(&mut spot, &quote_tokens, by, (base, quote), now).map(|r| r.map(Some)),
            "direct" => {
                let p = &prices[f("price")];
                let px = Decimal96::new(false, num(p[2]), num(p[1])).unwrap();
                pairs.register(&mut spot, &quote_tokens, by, (base, quote), px, now).map(|r| r.map(Some))
            }
            _ => {
                // the quote's USDC pair answers price 1; every other pair the case's price
                let one = pairs.pairs.iter().position(|p| (p.base, p.quote) == (quote, 0)).unwrap();
                let scale = 10u64.pow(u32::from(8 - spot.tokens[quote].sz_decimals));
                let base_px = match f("price") {
                    "p" => 123_456_789,
                    "0" => 0,
                    _ => u64::MAX,
                };
                pairs.list_native_pair(&mut spot, &quote_tokens, base, quote, &mut reserves, now, |s| {
                    if s == one { scale } else { base_px }
                })
            }
        };
        let expected = f("outcome");
        let (outcome, done) = match result {
            Err(_) => ("panic".to_string(), None),
            Ok(Ok(done)) => ("0x1a2".to_string(), done),
            Ok(Err(PairRefusal::NoToken(index))) => (format!("0xfa:{index}"), None),
            Ok(Err(PairRefusal::Text(text))) => (format!("0xee:{text}"), None),
            Ok(Err(PairRefusal::Tag(tag))) => (format!("{tag:#x}"), None),
        };
        *counts.entry(outcome.clone()).or_default() += 1;
        if expected.starts_with("panic:") {
            assert_eq!(outcome, "panic", "{context}");
            continue;
        }
        assert_eq!(outcome, expected, "{context}");
        if !is_arm {
            assert_eq!(done.as_ref().map_or("-".into(), |d| d.spot.to_string()), f("pair"), "{context}");
        }
        let after = shown_after(&before, &pairs, &spot, now, a[2], name_of);
        let columns = ["new_pairs", "listed", "new_books", "auction_after", "wallets_after", "fees_after"];
        assert_eq!(after, columns.map(f), "{context}");
        let fee = done.and_then(|d| d.fee);
        assert_eq!(fee.as_ref().is_some_and(|e| e.fees_saturated), f("alerts") != "-", "{context}");
        assert_eq!(shown_event(fee.as_ref(), name_of), f("event"), "{context}");
        if is_arm {
            let changed = reserves.iter().filter(|(k, v)| old_reserves.get(k).map(show_value) != Some(show_value(v)));
            let changed = changed.map(|(k, v)| format!("{k}={}", show_value(v))).collect();
            assert_eq!(format!("{}:{}", reserves.len(), or_dash(changed, ";")), f("reserves_after"), "{context}");
        }
    }
    assert_eq!(counts.values().sum::<usize>(), CASES.lines().count() - 1, "{counts:?}");
    assert!(counts["0x1a2"] > 300 && counts["panic"] > 100, "{counts:?}");
}
