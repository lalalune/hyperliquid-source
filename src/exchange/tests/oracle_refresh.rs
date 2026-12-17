//! Rows interpreted from the node #115 instructions by
//! research/work-items/RE-010-node115-oracle-refresh/verify.py.

use std::collections::BTreeMap;

use action_wire::eip712::ChainSelector;
use exchange::assets::{
    Pdi, PerpAssetMeta, PerpMeta, SpotMeta, SpotPairMeta, SpotTokenMeta, Token,
};
use exchange::oracle_refresh::*;
use exchange::reserve_config::{Reserve, ShareState};
use exchange::reserve_vote::SpotView;

fn number<T: std::str::FromStr<Err: std::fmt::Debug>>(text: &str) -> T {
    text.parse().unwrap()
}

fn rows(text: &str) -> impl Iterator<Item = &str> {
    text.split(' ').filter(|row| *row != "-")
}

fn entries(text: &str) -> impl Iterator<Item = (u64, &str)> {
    rows(text).map(|row| {
        let (key, value) = row.split_once(':').unwrap();
        (number(key), value)
    })
}

fn time(text: &str) -> [u32; 3] {
    let words: Vec<u32> = text.split('/').map(number).collect();
    words.try_into().unwrap()
}

fn bits(text: &str) -> f64 {
    f64::from_bits(u64::from_str_radix(text, 16).unwrap())
}

/// What `reserve` in verify.py makes, around a price and its bounds.
fn plain(px: &str) -> String {
    let px: Vec<_> = px.split('/').collect();
    let (e8, one) = (100_000_000u64, 100_000_000_000_000u64);
    format!(
        "-/{}/{}/5/0/{}/{}/{}/1/2/{one}/{}/3/4/{one}/0/{one}/{}/{}/16602608/2000/700000000",
        px[0],
        700 * e8,
        px[1],
        px[2],
        300 * e8,
        1000 * e8,
        one / 20,
        one / 10 * 8
    )
}

fn reserves(text: &str) -> BTreeMap<u64, Reserve> {
    let reserve = |(token, row): (u64, &str)| {
        let full = match row.split('/').count() {
            3 => plain(row),
            _ => row.to_owned(),
        };
        let (ltv, row) = full.split_once('/').unwrap();
        let w: Vec<u64> = row.split('/').map(number).collect();
        let side = |at: usize| ShareState {
            total_shares: w[at],
            mint_cap: w[at + 1],
            user_mint_cap: w[at + 2],
            index: w[at + 3],
        };
        let reserve = Reserve {
            ltv: (ltv != "-").then(|| number(ltv)),
            oracle_px: w[0],
            balances: [w[1], w[2], w[3]],
            min_oracle_px: w[4],
            max_oracle_px: w[5],
            borrow_state: side(6),
            supply_state: side(10),
            rate_curve: [w[14], w[15], w[16], w[17]],
            last_accrual: [18, 19, 20].map(|at| w[at] as u32),
        };
        (token, reserve)
    };
    entries(text).map(reserve).collect()
}

fn check(line: &str) -> bool {
    let f: Vec<_> = line.split('\t').collect();
    let (len, special) = f[6].split_once(' ').unwrap_or((f[6], "-"));
    let token = SpotTokenMeta {
        sz_decimals: 8,
        wei_decimals: 8,
    };
    let mut tokens = vec![token; number(len)];
    let mut token_spots = vec![Vec::new(); tokens.len()];
    for (at, row) in entries(special) {
        let row: Vec<_> = row.split('/').collect();
        tokens[at as usize] = SpotTokenMeta {
            sz_decimals: number(row[0]),
            wei_decimals: number(row[1]),
        };
        let listed = row[2].split('+').filter(|pair| !pair.is_empty());
        token_spots[at as usize] = listed.map(number).collect();
    }
    let pairs = rows(f[7]).map(|row| {
        let (base, quote) = row.split_once('/').unwrap();
        SpotPairMeta {
            base: Token(number(base)),
            quote: Token(number(quote)),
        }
    });
    let meta = SpotMeta::new(pairs.collect(), tokens);
    let prices = entries(f[8]).map(|(token, px)| (token, number(px)));
    let spot = SpotView {
        meta: &meta,
        token_spots: &token_spots,
        prices: &prices.collect(),
    };

    let (dex, known) = f[9].split_once(' ').unwrap_or((f[9], "-"));
    let dex: Vec<usize> = dex.split(':').map(number).collect();
    let unused = PerpAssetMeta {
        name: "X".into(),
        sz_decimals: 2,
        max_leverage: 1,
    };
    let mut universe = vec![unused; dex[1]];
    let mut perp_prices = vec![PerpPrices::default(); dex[2]];
    for (at, row) in entries(known) {
        let row: Vec<_> = row.split('/').collect();
        if let Some(perp) = universe.get_mut(at as usize) {
            perp.name = row[0].into();
            perp.sz_decimals = number(row[1]);
        }
        if let Some(prices) = perp_prices.get_mut(at as usize) {
            prices.oracle = number(row[2]);
            prices.mark = number(row[3]);
        }
    }
    let sources = PriceSources {
        chain: ChainSelector::from_byte(number(f[0])).unwrap(),
        spot: &spot,
        native_token: (f[5] != "-").then(|| number(f[5])),
        perps: &PerpMeta::new(Pdi(dex[0] as u64), universe),
        perp_prices: &perp_prices,
        usdt_usdc_px: bits(f[3]),
        native_px: bits(f[4]),
    };

    let mut state = reserves(f[10]);
    let found = refresh_reserves(&mut state, &sources, time(f[1]), number(f[2]));
    if f[11].starts_with("panic:") {
        assert!(found.is_err(), "{line}");
        return false;
    }
    let mut expected = reserves(f[10]);
    expected.extend(reserves(f[11]));
    assert_eq!(state, expected, "{line}");
    let texts = |texts: &str| {
        texts
            .replace('_', " ")
            .split(',')
            .map(String::from)
            .collect()
    };
    let expected: BTreeMap<u64, Vec<String>> = entries(f[12])
        .map(|(token, row)| (token, texts(row)))
        .collect();
    let found: BTreeMap<u64, Vec<String>> = found
        .unwrap()
        .into_iter()
        .map(|(token, row)| (token, row.into_iter().map(String::from).collect()))
        .collect();
    assert_eq!(found, expected, "{line}");
    true
}

#[test]
fn refreshes_match_the_target() {
    let rows = include_str!("data/oracle_refresh.tsv").lines().skip(1);
    let finished: Vec<_> = rows.map(check).collect();
    let panics = finished.iter().filter(|finished| !**finished).count();
    assert_eq!((finished.len(), panics), (1711, 85));
}

#[test]
fn due_steps_match_the_target() {
    let mut steps = 0;
    for line in include_str!("data/borrow_lend_due.tsv").lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let mut clock = StepClock {
            interval_ms: number(f[1]),
            last: number(f[2]),
        };
        if f[3] == "panic" {
            assert_eq!(clock.interval_ms, 0, "{line}");
            assert!(std::panic::catch_unwind(move || clock.due(time(f[0]))).is_err());
            continue;
        }
        let due = clock.due(time(f[0]));
        assert_eq!(format!("{}:{}", u8::from(due), clock.last), f[3], "{line}");
        steps += 1;
    }
    assert_eq!(steps, 734);
}
