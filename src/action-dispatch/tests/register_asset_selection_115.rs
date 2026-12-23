//! RE-007 #3920. Replay the #115 records of
//! research/work-items/RE-007-i3920-register-asset-route-checks: the
//! selection 0x2947ff0 on Hip3DeployAction raw 0, 1 and 17 (arms 0x2948061
//! and 0x29481e7) followed by the class check 0x2c206b0, run from the central
//! caller 0x2c1c680. Vectors with an alias or an address-set entry belong to
//! the admission wrapper and are skipped here.
use action_dispatch::{
    checks::{DexState, TradingState},
    selection::{ActionView, DispatchError, SelectorState},
};
use std::collections::BTreeMap;

const ROUTES: &str = include_str!(
    "../../../research/work-items/RE-007-i3920-register-asset-route-checks/routes.tsv"
);
const NONE: u64 = 1 << 63;

fn user(name: &str) -> [u8; 20] {
    match name {
        "Z" => [0x7f; 20],
        "S" => {
            let mut a = [0; 20];
            a[0] = 0x20;
            a[19] = 5;
            a
        }
        other => panic!("user {other}"),
    }
}

fn expand(spec: &str) -> Vec<u8> {
    match spec {
        "\"\"" => Vec::new(),
        _ => match spec.split_once('*') {
            Some((byte, count)) => byte.repeat(count.parse().unwrap()).into_bytes(),
            None => spec.as_bytes().to_vec(),
        },
    }
}

fn state() -> TradingState {
    let mut state = TradingState::default();
    // The packet's table: Main "" (+0x408 = 0), abc (+0x408 = 0, present),
    // xyz (+0x408 = i64::MIN+1, absent), N*101.
    state.dexes.push(DexState {
        approvals: Some(BTreeMap::new()),
        ..Default::default()
    });
    for (name, present) in [("abc", true), ("xyz", false), ("N*101", true)] {
        state.dexes.push(DexState {
            name: Some(expand(name)),
            approvals: present.then(BTreeMap::new),
            ..Default::default()
        });
    }
    state
}

fn put(data: &mut [u8], offset: usize, n: u64) {
    data[offset..offset + 8].copy_from_slice(&n.to_le_bytes());
}

struct Row {
    label: String,
    raw: u8,
    caller: [u8; 20],
    dex: Vec<u8>,
    schema: Option<u8>,
    account: Option<u8>,
    outcome: String,
    after: Option<u8>,
}

fn rows() -> Vec<Row> {
    let mut out = Vec::new();
    for line in ROUTES.lines().filter(|l| !l.starts_with('#')) {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols[2] != "central" || cols[1].contains("alias") || cols[1].contains("set ") {
            continue;
        }
        let mut row = Row {
            label: cols[0].to_owned(),
            raw: 0,
            caller: [0; 20],
            dex: Vec::new(),
            schema: None,
            account: None,
            outcome: cols[5].to_owned(),
            after: cols[6].parse().ok(),
        };
        for part in cols[1].split("; ") {
            let (key, value) = part.split_once(' ').unwrap();
            match key {
                "raw" => row.raw = value.parse().unwrap(),
                "caller" => row.caller = user(value),
                "DEX" => row.dex = expand(value.split(' ').next().unwrap()),
                "schema" => row.schema = value.strip_prefix("Some, +0x3d=").map(|b| b.parse().unwrap()),
                "account" => {
                    row.account = (value != "none").then(|| {
                        let (who, byte) = value.split_once(":+0x3d=").unwrap();
                        assert_eq!(user(who), row.caller);
                        byte.parse().unwrap()
                    })
                }
                _ => panic!("setup {part}"),
            }
        }
        out.push(row);
    }
    out
}

fn run(row: &Row, flip_schema_word: bool) -> (String, Option<u8>) {
    let mut s = state();
    if let Some(byte) = row.account {
        s.users.insert(row.caller, match byte {
            2 => None,
            b => Some(b != 0),
        });
    }
    // Action image: word 0x86 + 68 at +0, the Hip3DeployAction value at +8.
    let mut d = [0u8; 0xb0];
    put(&mut d, 0, 0x86 + 68);
    d[8] = row.raw;
    match row.schema {
        None => put(&mut d, 0x10, NONE),
        Some(flag) => {
            put(&mut d, 0x10, 9);
            d[0x45] = flag;
        }
    }
    if flip_schema_word {
        let word = if row.schema.is_none() { 0 } else { NONE };
        put(&mut d, 0x10, word);
    }
    put(&mut d, 0x90, row.dex.len() as u64);
    let strings = [(0x80, row.dex.as_slice())];
    let a = ActionView {
        strings: &strings,
        ..ActionView::inline(&d)
    };
    let outcome = match SelectorState::default().select(&a, &s, |va, _| panic!("resolver {va:#x}")) {
        Err(DispatchError::Rejected(code)) => format!("0xf:{code:#x}"),
        Err(other) => format!("{other:?}"),
        Ok(keys) => match s.check(row.caller, keys, false) {
            Ok(()) => "adapter".to_owned(),
            Err(code) => format!("0xf:{code:#x}"),
        },
    };
    let after = row.account.map(|_| match s.users[&row.caller] {
        None => 2,
        Some(class) => class as u8,
    });
    (outcome, after)
}

#[test]
fn register_asset_selection_matches_115_records() {
    let rows = rows();
    assert_eq!(rows.len(), 46, "central rows without alias or set");
    for row in &rows {
        let want = if row.outcome.starts_with("adapter") { "adapter" } else { &row.outcome };
        assert_eq!(run(row, false), (want.to_owned(), row.after), "{}", row.label);
    }
}

/// Mutation control: inverting the schema word must change the records whose
/// DEX has no row (raw 0/1 only), and only those.
#[test]
fn schema_word_decides_the_missing_row_case() {
    let mut changed = 0;
    for row in &rows() {
        let want = if row.outcome.starts_with("adapter") { "adapter" } else { &row.outcome };
        let got = run(row, true);
        let new_dex = row.dex.as_slice() == b"qqq" || row.dex.as_slice() == "M".repeat(100).as_bytes();
        if got != (want.to_owned(), row.after) {
            assert!(new_dex && row.raw != 17, "{}", row.label);
            changed += 1;
        } else {
            assert!(!new_dex || row.raw == 17, "{}", row.label);
        }
    }
    assert_eq!(changed, 22);
}
