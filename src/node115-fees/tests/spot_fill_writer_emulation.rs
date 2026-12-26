//! Replays the node #115 spot fill writer interpreted by
//! `research/work-items/RE-004-i3913-spot-fill-writer/verify.py`: `0x3c10000` from entry to
//! return with `0x434f660`, `0x3d4e450`, `0x3c07600`, `0x3c1ae50`, `0x3c1a250` and the ledger and
//! day-window code as target code.

use std::collections::{BTreeMap, VecDeque};

use node115_assets::qtys::OverflowKind;
use node115_fees::credit::SecondarySplitRow;
use node115_fees::daily_lanes::DailyVolumes;
use node115_fees::fill_settlement::{FeeUsers, FillQuoteRecord};
use node115_fees::spot_fill::{
    Site, SiteSink, SpotFill, SpotVolumes, Valuation, VolumeEntry, VolumeMode, raw_volume,
    scaled_volume, settle_spot_fill,
};
use node115_fees::token_settlement::{Address, TokenStates, UserEntry};
use node115_fees::token_state::UserTokenState;

const CASES: &str =
    include_str!("../../../research/work-items/RE-004-i3913-spot-fill-writer/cases.tsv");

// Spot state of the fixture (verify.py): token decimals (+0x48, +0x49), the A+0x350 and A+0x338
// sets, the A+0x298 entries and the A+0x1c8 factor.
const DECIMALS: [(u64, u32, u32); 5] = [(0, 6, 6), (5, 2, 8), (9, 4, 6), (12, 3, 3), (13, 3, 3)];
const QUOTE_SET: [u64; 2] = [5, 13];
const BASE_SET: [u64; 1] = [12];
const PRICES: [(u64, u64); 5] = [(0, 1), (5, 3), (9, 11), (12, 250), (13, 1000)];
const FACTOR: f64 = 0.4;

type Users = Vec<(Address, String, Vec<(u64, UserTokenState)>)>;
type Days = Vec<(u32, u64, u64)>;

#[derive(Default)]
struct Log(Vec<&'static str>);

impl SiteSink for Log {
    fn report(&mut self, site: Site, kind: OverflowKind) {
        self.0.push(match (site, kind) {
            (Site::Volume, OverflowKind::UnsignedAdd) => "0x6493948",
            (Site::Distributor, OverflowKind::UnsignedAdd) => "0x6487460",
            (Site::Distributor, OverflowKind::UnsignedSub) => "0x6487478",
            other => panic!("unexpected report {other:?}"),
        });
    }
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn address(text: &str) -> Address {
    hex(text).try_into().unwrap()
}

fn word(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

/// Decodes the 0x88-byte side record (side `+0x38..+0xbf`) by the offsets `0x3c10000` reads.
fn record(text: &str, shares: &str) -> FillQuoteRecord {
    let bytes = hex(text);
    assert_eq!(bytes.len(), 0x88);
    let rows: Vec<SecondarySplitRow> = if shares == "-" {
        Vec::new()
    } else {
        shares
            .split(',')
            .map(|row| {
                let (numerator, recipient) = row.split_once(':').unwrap();
                SecondarySplitRow {
                    numerator: numerator.parse().unwrap(),
                    recipient: address(recipient),
                }
            })
            .collect()
    };
    let builder = (word(&bytes, 0x28) != 1 << 63).then(|| {
        assert_eq!(word(&bytes, 0x38) as usize, rows.len(), "row count");
        (
            rows,
            word(&bytes, 0x40),
            bytes[0x48..0x5c].try_into().unwrap(),
        )
    });
    FillQuoteRecord {
        tag: word(&bytes, 0),
        referral_amount: word(&bytes, 8),
        referrer: bytes[0x10..0x24].try_into().unwrap(),
        builder,
        debit: word(&bytes, 0x60),
        rebate: word(&bytes, 0x68),
        trial: word(&bytes, 0x70),
    }
}

fn ledger_rows(text: &str) -> Vec<(u64, UserTokenState)> {
    if text == "-" {
        return Vec::new();
    }
    text.split(',')
        .map(|row| {
            let w: Vec<u64> = row.split(':').map(|n| n.parse().unwrap()).collect();
            (w[0], UserTokenState::from_words(w[1..].try_into().unwrap()))
        })
        .collect()
}

fn users(text: &str) -> Users {
    text.split(';')
        .map(|entry| {
            let (user, ledger) = entry.split_once('=').unwrap();
            let (kind, body) = ledger.split_once('/').unwrap();
            (address(user), kind.to_string(), ledger_rows(body))
        })
        .collect()
}

fn days(text: &str) -> Days {
    if text.is_empty() {
        return Vec::new();
    }
    text.split(',')
        .map(|row| {
            let w: Vec<u64> = row.split(':').map(|n| n.parse().unwrap()).collect();
            (w[0] as u32, w[1], w[2])
        })
        .collect()
}

fn volumes(text: &str) -> Vec<(Address, u64, u64, Days)> {
    text.split(';')
        .map(|entry| {
            let (user, body) = entry.split_once('=').unwrap();
            let mut p = body.splitn(3, ':');
            let scaled = p.next().unwrap().parse().unwrap();
            let raw = p.next().unwrap().parse().unwrap();
            (address(user), scaled, raw, days(p.next().unwrap()))
        })
        .collect()
}

fn ring(rows: &Days) -> DailyVolumes<u32> {
    DailyVolumes::Ring(
        rows.iter()
            .map(|&(d, a, b)| (d, (a, b)))
            .collect::<VecDeque<_>>(),
    )
}

fn listed(window: &DailyVolumes<u32>) -> Days {
    match window {
        DailyVolumes::Ring(rows) => rows.iter().map(|&(d, (a, b))| (d, a, b)).collect(),
        DailyVolumes::Tree(rows) => rows.iter().map(|(&d, &(a, b))| (d, a, b)).collect(),
    }
}

fn rows_of(states: &TokenStates) -> (String, Vec<(u64, UserTokenState)>) {
    let kind = match states {
        TokenStates::Deque(_) => "deque",
        TokenStates::Tree(_) => "tree",
    };
    (kind.to_string(), states.rows())
}

fn valuation(base: u64, quote: u64) -> Valuation {
    let price = |t: u64| PRICES.iter().find(|p| p.0 == t).unwrap().1;
    let exponent = |t: u64| {
        let (_, a, b) = DECIMALS.iter().find(|d| d.0 == t).unwrap();
        b - a
    };
    if quote == 0 {
        Valuation::Converted {
            price: price(0),
            exponent: 0,
        }
    } else if QUOTE_SET.contains(&quote) {
        Valuation::Converted {
            price: price(quote),
            exponent: exponent(quote),
        }
    } else if BASE_SET.contains(&base) {
        Valuation::BaseValue { value: price(base) }
    } else {
        Valuation::Unpriced
    }
}

struct Outcome {
    fees: FeeUsers,
    volumes: SpotVolumes,
    reports: String,
}

fn run(f: &[&str]) -> Outcome {
    let side: usize = f[1].parse().unwrap();
    let pair: Vec<Address> = f[2].split(',').map(address).collect();
    let (base, quote): (u64, u64) = (f[3].parse().unwrap(), f[4].parse().unwrap());
    let classified = f[5] != "-";
    let mode1: Vec<u64> = if f[6] == "-" {
        Vec::new()
    } else {
        f[6].split(',').map(|t| t.parse().unwrap()).collect()
    };
    let (size, price): (u64, u64) = (f[7].parse().unwrap(), f[8].parse().unwrap());
    let raw = raw_volume(size, price, valuation(base, quote)).unwrap();
    let mode = if mode1.contains(&base) {
        VolumeMode::Fifth
    } else if classified {
        VolumeMode::Factor(FACTOR)
    } else {
        VolumeMode::Plain
    };
    let scaled = scaled_volume(raw, mode);
    assert_eq!(raw.to_string(), f[11], "{}: raw volume", f[0]);
    assert_eq!(scaled.to_string(), f[12], "{}: scaled volume", f[0]);
    let quote_record = record(f[13], f[14]);
    let mut fees = FeeUsers::default();
    for (user, kind, rows) in users(f[16]) {
        let tokens = match kind.as_str() {
            "deque" => TokenStates::Deque(rows.into_iter().collect()),
            _ => TokenStates::Tree(rows.into_iter().collect()),
        };
        fees.users.push((
            user,
            UserEntry {
                tokens,
                ..UserEntry::default()
            },
        ));
    }
    let mut spot = SpotVolumes {
        users: volumes(f[19])
            .into_iter()
            .map(|(user, scaled_total, raw_total, rows)| {
                (
                    user,
                    VolumeEntry {
                        scaled_total,
                        raw_total,
                        days: ring(&rows),
                    },
                )
            })
            .collect(),
        exchange: ring(&days(f[21])),
    };
    let fill = SpotFill {
        side,
        users: [pair[0], pair[1]],
        marker: f[10].parse().unwrap(),
        date: f[9].parse().unwrap(),
        token: quote,
        classified,
        raw,
        scaled,
        quote: &quote_record,
    };
    let mut log = Log::default();
    settle_spot_fill(&mut fees, &mut spot, &fill, &mut log);
    Outcome {
        fees,
        volumes: spot,
        reports: if log.0.is_empty() {
            "-".to_string()
        } else {
            log.0.join(",")
        },
    }
}

fn lines() -> Vec<Vec<&'static str>> {
    CASES
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 23, "{line}");
            f
        })
        .collect()
}

#[test]
fn settle_spot_fill_replays_the_interpreted_writer() {
    let all = lines();
    assert_eq!(all.len(), 40);
    for f in &all {
        let label = f[0];
        let out = run(f);
        assert_eq!(out.reports, f[15], "{label}: reports");
        for (user, kind, rows) in users(f[17]) {
            let (_, entry) = out
                .fees
                .users
                .iter()
                .find(|(address, _)| *address == user)
                .unwrap();
            assert_eq!(rows_of(&entry.tokens), (kind, rows), "{label}: ledger");
        }
        let second: BTreeMap<(Address, u64), u64> = if f[18] == "-" {
            BTreeMap::new()
        } else {
            f[18]
                .split(',')
                .map(|e| {
                    let p: Vec<&str> = e.split(':').collect();
                    (
                        (address(p[0]), p[1].parse().unwrap()),
                        p[2].parse().unwrap(),
                    )
                })
                .collect()
        };
        assert_eq!(
            out.fees.collected_builder_fees, second,
            "{label}: second map"
        );
        for (user, scaled, raw, rows) in volumes(f[20]) {
            let entry = &out.volumes.users[&user];
            assert_eq!(
                (entry.scaled_total, entry.raw_total, listed(&entry.days)),
                (scaled, raw, rows),
                "{label}: volume value"
            );
        }
        assert_eq!(
            listed(&out.volumes.exchange),
            days(f[22]),
            "{label}: exchange window"
        );
    }
}

#[test]
fn spot_records_reach_the_distributor_unscaled() {
    // The perp writer multiplies the record by 100 (0x46a6860); the spot writer does not.
    for f in lines()
        .iter()
        .filter(|f| f[0] == "unclassified kind 1 referral")
    {
        let quote = record(f[13], f[14]);
        let out = run(f);
        let alice = address(&f[2][..40]);
        let (_, entry) = out.fees.users.iter().find(|(a, _)| *a == alice).unwrap();
        let cell = entry
            .tokens
            .rows()
            .into_iter()
            .find(|r| r.0 == 0)
            .unwrap()
            .1;
        let before = ledger_rows("0:1000:1001:1002:1003:1004:1005")[0].1;
        assert_eq!(cell.t - before.t, quote.trial);
        assert_eq!(cell.r - before.r, quote.referral_amount);
        assert_eq!(cell.f - before.f, quote.debit - quote.rebate - quote.trial);
    }
}

#[test]
fn classified_tokens_credit_both_sides_only_beyond_the_builder_amount() {
    let all = lines();
    let at = |label: &str| all.iter().find(|f| f[0] == label).unwrap();
    let v_of = |f: &[&str], who: usize| -> u64 {
        let out = run(f);
        let user = address(&f[2][41 * who..41 * who + 40]);
        let (_, entry) = out.fees.users.iter().find(|(a, _)| *a == user).unwrap();
        entry
            .tokens
            .rows()
            .iter()
            .find(|r| r.0 == 0)
            .map_or(0, |r| r.1.v)
    };
    let below = at("classified, fee net of referral at the builder amount: no V, no volume");
    let above = at("classified, fee one above the builder amount");
    assert_eq!(v_of(below, 1), 0);
    assert_eq!(v_of(above, 1), 1_234_567);
}

/// 0x3c0e500 keeps the ask quote but rewrites a bid with only the
/// payable builder amount. These records come from 0x3c16680 via that
/// outcome pass. The ledger and volume fields are from 0x3c10000.
#[test]
fn outcome_pass_records_reach_the_spot_ledger() {
    const PATH: &str =
        include_str!("../../../research/work-items/RE-004-i3913-fees-review-boundaries/spot.log");
    let mut lines = PATH.lines().skip(1);
    let addresses = [1, 2, 7, 8, 5, 6].map(|n| [n; 20]);
    let mut cases = 0;
    while let Some(case) = lines.next() {
        let side = case.split_whitespace().nth(1).unwrap().parse().unwrap();
        let source = lines.next().unwrap().strip_prefix("quote ").unwrap();
        let stored = lines.next().unwrap().strip_prefix("record ").unwrap();
        assert_eq!(source == stored, side == 1, "{case}");
        let quote = record(stored, "-");
        // The credit fixture exports five presence masks and one report
        // field, six cells (V, U, r, F, T, builder), then the two users'
        // totals and days followed by the exchange day.
        let expected: Vec<_> = lines
            .next()
            .unwrap()
            .strip_prefix("ledger ")
            .unwrap()
            .split_whitespace()
            .collect();
        assert_eq!(expected.len(), 52);
        let value = |i: usize| expected[i].parse::<u64>().unwrap();
        let mut fees = FeeUsers::default();
        let mut spot = SpotVolumes {
            users: BTreeMap::new(),
            exchange: DailyVolumes::Ring(VecDeque::new()),
        };
        let mut log = Log::default();
        let date = 0xf6401a;
        let fill = SpotFill {
            side,
            users: [addresses[0], addresses[1]],
            marker: 1,
            date,
            token: 0,
            classified: true,
            raw: 10_000_000,
            scaled: 15_000_000,
            quote: &quote,
        };
        settle_spot_fill(&mut fees, &mut spot, &fill, &mut log);
        assert_eq!(expected[5], "-");
        assert!(log.0.is_empty());
        assert_eq!(fees.users.len(), value(0).count_ones() as usize);
        assert_eq!(
            fees.collected_builder_fees.len(),
            value(1).count_ones() as usize
        );
        for (i, user) in addresses.into_iter().enumerate() {
            let offset = 6 + i * 6;
            let entry = fees.users.iter().find(|(addr, _)| *addr == user);
            assert_eq!(entry.is_some(), value(0) & (1 << i) != 0, "{case}");
            if let Some((_, entry)) = entry {
                let cell = UserTokenState::from_words([
                    value(offset),
                    value(offset + 1),
                    0,
                    value(offset + 2),
                    value(offset + 3),
                    value(offset + 4),
                ]);
                assert_eq!(rows_of(&entry.tokens).1, [(0, cell)], "{case}");
            }
            assert_eq!(
                fees.collected_builder_fees.get(&(user, 0)).copied(),
                (value(1) & (1 << i) != 0).then(|| value(offset + 5)),
                "{case}"
            );
        }
        assert_eq!(spot.users.len(), value(2).count_ones() as usize);
        for (i, address) in addresses[..2].iter().enumerate() {
            let entry = spot.users.get(address);
            assert_eq!(entry.is_some(), value(2) & (1 << i) != 0);
            if let Some(entry) = entry {
                assert_eq!(
                    (entry.scaled_total, entry.raw_total),
                    (value(42 + 2 * i), value(43 + 2 * i))
                );
                assert_eq!(
                    entry.days.get(&date).copied(),
                    (value(3) & (1 << i) != 0).then(|| (value(46 + 2 * i), value(47 + 2 * i)))
                );
            }
        }
        assert_eq!(
            spot.exchange.get(&date).copied(),
            (value(4) != 0).then(|| (value(50), value(51)))
        );
        cases += 1;
    }
    assert_eq!(cases, 8);
}
