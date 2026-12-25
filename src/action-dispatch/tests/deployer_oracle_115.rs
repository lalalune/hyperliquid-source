//! Replays the #115 runs of raw 2 (`setOracle`) against `set_oracle`. Each
//! record of `oracle.tsv` comes from the deploy dispatcher `0x2c47660` run
//! from its entry to its return (packet
//! `research/work-items/RE-007-i3920-set-oracle`).

use std::collections::BTreeMap;

use action_dispatch::deployer_oracle::{
    Dex, MIN_INTERVAL_MS, Market, Refusal, Submitted, set_oracle,
};
use clearinghouse::oracle_write::{PriceRow, PriceSlot};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-007-i3920-set-oracle/oracle.tsv");

/// Decided before the prices are read: name, permission, disabled and Star.
/// The tests of the node cover them.
const EARLIER: [&str; 7] = [
    "no-name",
    "unknown-name",
    "name-10",
    "stranger",
    "disabled-",
    "star",
    "granted-others",
];

fn expand(text: &str) -> String {
    let Some((head, count)) = text.split_once('*') else {
        return text.into();
    };
    let (head, last) = head.split_at(head.len() - 1);
    head.to_owned() + &last.repeat(count.parse().unwrap())
}

fn texts(list: &str) -> BTreeMap<String, String> {
    if let Some(n) = list.strip_suffix(" entries") {
        return (0..n.parse().unwrap())
            .map(|i| (format!("xyz:{i:05}"), "1".into()))
            .collect();
    }
    let items = list.split(' ').filter(|item| *item != "-");
    let entry = |item: &str| {
        let (coin, text) = item.split_once('=').unwrap();
        let coin = match coin.strip_prefix('/') {
            Some(main) => main.into(),
            None if coin.contains(':') => coin.into(),
            None => format!("xyz:{coin}"),
        };
        (expand(&coin), expand(text))
    };
    items.map(entry).collect()
}

fn leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

/// `year/ordinal/second.nanos` as nanoseconds.
fn nanos(time: &str) -> i128 {
    let [year, ordinal, rest] = time.split('/').collect::<Vec<_>>()[..] else {
        panic!("{time}")
    };
    let (second, nanos) = rest.split_once('.').unwrap();
    let year: i64 = year.parse().unwrap();
    let days = (1970..year).map(|y| 365 + i64::from(leap(y))).sum::<i64>();
    let days = days + ordinal.parse::<i64>().unwrap() - 1;
    i128::from(days * 86_400 + second.parse::<i64>().unwrap()) * 1_000_000_000
        + nanos.parse::<i128>().unwrap()
}

/// The lookup of a coin, which `set_oracle` leaves to its caller: Main has
/// BTC and ETH, and there is no other DEX with assets.
fn lookup(coin: &str, assets: &[(&str, u8)]) -> Result<(), u16> {
    match coin.split_once(':') {
        _ if coin.len() > 100 => Err(0x158),
        None if ["BTC", "ETH"].contains(&coin) => Err(0xf8),
        Some((dex, _)) if dex != "xyz" => Err(0x156),
        _ if assets.iter().any(|(name, _)| *name == coin) => Ok(()),
        _ => Err(0x68),
    }
}

/// Times stand for themselves, by their place in this list.
#[derive(Default)]
struct Times(Vec<String>);

impl Times {
    fn id(&mut self, time: &str) -> [u32; 3] {
        let at = self.0.iter().position(|t| t == time).unwrap_or_else(|| {
            self.0.push(time.into());
            self.0.len() - 1
        });
        [at as u32 + 1, 0, 0]
    }
}

struct State {
    rows: Vec<PriceRow>,
    halted: Vec<usize>,
    updated: String,
}

fn state(text: &str, times: &mut Times) -> State {
    let [rows, halted, updated] = text.split(" | ").collect::<Vec<_>>()[..] else {
        panic!("{text}")
    };
    let mut slot = |text: &str| {
        let (prices, time) = text.split_once('@').unwrap();
        let (px, daily) = prices.split_once(':').unwrap();
        PriceSlot {
            px: px.parse().unwrap(),
            daily_px: daily.parse().unwrap(),
            time: times.id(time),
        }
    };
    State {
        rows: rows
            .split(" , ")
            .map(|row| {
                row.split(' ')
                    .map(&mut slot)
                    .collect::<Vec<_>>()
                    .try_into()
                    .unwrap()
            })
            .collect(),
        halted: halted
            .split(' ')
            .filter(|i| *i != "-")
            .map(|i| i.parse().unwrap())
            .collect(),
        updated: updated.into(),
    }
}

#[test]
fn every_record_of_the_target_is_reproduced() {
    let assets = ORACLE
        .lines()
        .find_map(|line| line.strip_prefix("# assets of xyz\t"))
        .unwrap();
    let assets: Vec<(&str, u8)> = assets
        .split(' ')
        .map(|asset| {
            let mut fields = asset.split('/');
            (
                fields.next().unwrap(),
                fields.next().unwrap().parse().unwrap(),
            )
        })
        .collect();
    let (mut replayed, mut earlier) = (0, 0);
    for line in ORACLE.lines().filter(|line| !line.starts_with('#')) {
        let [label, setup, _, actions, last, before, results] =
            line.split('\t').collect::<Vec<_>>()[..]
        else {
            panic!("{line}")
        };
        if EARLIER.iter().any(|prefix| label.starts_with(prefix)) {
            earlier += 1;
            continue;
        }
        let range = setup
            .split(", ")
            .find_map(|item| item.strip_prefix("range "));
        let last: Vec<u64> = last
            .split(' ')
            .map(|price| price.parse().unwrap())
            .collect();
        let mut times = Times::default();
        let mut now = state(before, &mut times);
        for (action, result) in actions.split(" ;; ").zip(results.split(" ;; ")) {
            let [when, oracle, marks, external] = action.split(" ~ ").collect::<Vec<_>>()[..]
            else {
                panic!("{action}")
            };
            let when = when.split(' ').next().unwrap();
            let marks = match (marks, marks.strip_suffix(" lists")) {
                ("none", _) => Vec::new(),
                (_, Some(n)) => vec![BTreeMap::new(); n.parse().unwrap()],
                _ => marks.split(" & ").map(texts).collect(),
            };
            let submitted = Submitted {
                oracle: texts(oracle),
                marks,
                external: texts(external),
            };
            let markets: Vec<_> = assets
                .iter()
                .enumerate()
                .map(|(i, &(name, size_decimals))| Market {
                    name: name.as_bytes(),
                    size_decimals,
                    last_trade: last[i],
                    halted: now.halted.contains(&i),
                })
                .collect();
            let dex = Dex {
                index: 2,
                daily_px_range: range.map_or(7, |n| n.parse().unwrap()),
                markets: &markets,
            };
            let [status, warnings, after] = result.split(" ~ ").collect::<Vec<_>>()[..] else {
                panic!("{result}")
            };
            let wait = i128::from(MIN_INTERVAL_MS) * 1_000_000;
            let too_soon = nanos(when) < nanos(&now.updated) + wait;
            let old = now.rows.clone();
            let unknown = submitted
                .coins()
                .find_map(|coin| lookup(coin, &assets).err());
            let got = if !submitted.counts_allowed() {
                Err("0x158".into())
            } else if let Some(tag) = unknown {
                Err(format!("{tag:#x}"))
            } else {
                let stamp = times.id(when);
                set_oracle(&dex, &mut now.rows, &submitted, stamp, too_soon).map_err(|e| match e {
                    Refusal::Text(text) => format!("0xf0 {text}"),
                    Refusal::Tag(tag) => format!("{tag:#x}"),
                })
            };
            match got {
                Ok(got) => {
                    let want: Vec<_> = warnings.split(" ^ ").filter(|w| *w != "-").collect();
                    assert_eq!(
                        ("ok", want),
                        (status, got.iter().map(String::as_str).collect()),
                        "{label}: {action}"
                    );
                }
                Err(got) => {
                    assert_eq!(got, status, "{label}: {action}");
                    assert_eq!(now.rows, old, "{label}: {action}");
                }
            }
            if after != "=" {
                let want = state(after, &mut times);
                assert_eq!(now.rows, want.rows, "{label}: {action}");
                assert_eq!(want.updated, when, "{label}: {action}");
                now.updated = want.updated;
            } else {
                assert_eq!(now.rows, old, "{label}: {action}");
            }
            replayed += 1;
        }
    }
    assert_eq!((replayed, earlier), (265, 28));
}
