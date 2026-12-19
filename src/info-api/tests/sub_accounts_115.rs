//! Compare the info-api `subAccounts` and `subAccounts2` writers with the #115 reply bytes
//! that the reply selector `0x2f00c30` produced for arms 19 and 20 (row writers `0x2f135d0`
//! and `0x2f13750`), as recorded by `RE-012-i11361-sub-accounts` and
//! `RE-012-i11361-sub-accounts2`. Each row's nested arm-8 and arm-9 values (`rows.tsv`) are
//! parsed back into the info-api reply types, written with the info-api writers, and the
//! whole reply must equal the node bytes. The amounts are the node's own decimal text, so
//! this checks keys, order, nesting, omission and escaping, not the f64 formatter.
//! Packet: `research/work-items/RE-015-i3921-sub-account-replies-115`.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot, PerpClearinghouseSummary};
use info_api::response::extended::{
    clearinghouse_state_json, sub_accounts2_json, sub_accounts_json, ClearinghouseStateReply,
    MarginSummaryReply, SubAccount2Entry, SubAccountAbstraction, SubAccountEntry,
};
use info_api::response::spot::{BalanceReply, EvmEscrowReply, SpotStateReply};

const SA_VECTORS: &str =
    include_str!("../../../research/work-items/RE-012-i11361-sub-accounts/vectors.tsv");
const SA_ROWS: &str =
    include_str!("../../../research/work-items/RE-012-i11361-sub-accounts/rows.tsv");
const SA2_VECTORS: &str =
    include_str!("../../../research/work-items/RE-012-i11361-sub-accounts2/vectors.tsv");
const SA2_ROWS: &str =
    include_str!("../../../research/work-items/RE-012-i11361-sub-accounts2/rows.tsv");

#[derive(Debug)]
enum J {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

fn parse(s: &[u8], i: &mut usize) -> J {
    match s[*i] {
        b'n' => {
            assert_eq!(&s[*i..*i + 4], b"null");
            *i += 4;
            J::Null
        }
        b't' => {
            assert_eq!(&s[*i..*i + 4], b"true");
            *i += 4;
            J::Bool(true)
        }
        b'f' => {
            assert_eq!(&s[*i..*i + 5], b"false");
            *i += 5;
            J::Bool(false)
        }
        b'"' => J::Str(parse_str(s, i)),
        b'[' => {
            *i += 1;
            let mut v = Vec::new();
            if s[*i] == b']' {
                *i += 1;
                return J::Arr(v);
            }
            loop {
                v.push(parse(s, i));
                *i += 1;
                match s[*i - 1] {
                    b',' => {}
                    b']' => return J::Arr(v),
                    c => panic!("array separator {c}"),
                }
            }
        }
        b'{' => {
            *i += 1;
            let mut v = Vec::new();
            if s[*i] == b'}' {
                *i += 1;
                return J::Obj(v);
            }
            loop {
                let k = parse_str(s, i);
                assert_eq!(s[*i], b':');
                *i += 1;
                v.push((k, parse(s, i)));
                *i += 1;
                match s[*i - 1] {
                    b',' => {}
                    b'}' => return J::Obj(v),
                    c => panic!("object separator {c}"),
                }
            }
        }
        _ => {
            let start = *i;
            while *i < s.len() && (s[*i] == b'-' || s[*i].is_ascii_digit()) {
                *i += 1;
            }
            assert!(*i > start, "value at {start}");
            J::Num(String::from_utf8(s[start..*i].to_vec()).unwrap())
        }
    }
}

fn parse_str(s: &[u8], i: &mut usize) -> String {
    assert_eq!(s[*i], b'"');
    *i += 1;
    let mut out = Vec::new();
    loop {
        let c = s[*i];
        *i += 1;
        match c {
            b'"' => return String::from_utf8(out).unwrap(),
            b'\\' => {
                let e = s[*i];
                *i += 1;
                match e {
                    b'"' | b'\\' | b'/' => out.push(e),
                    b'b' => out.push(8),
                    b'f' => out.push(12),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'u' => {
                        let h = std::str::from_utf8(&s[*i..*i + 4]).unwrap();
                        let cp = u32::from_str_radix(h, 16).unwrap();
                        *i += 4;
                        let ch = char::from_u32(cp).unwrap();
                        out.extend_from_slice(ch.to_string().as_bytes());
                    }
                    _ => panic!("escape {e}"),
                }
            }
            _ => out.push(c),
        }
    }
}

fn parse_all(text: &str) -> J {
    let mut i = 0;
    let v = parse(text.as_bytes(), &mut i);
    assert_eq!(i, text.len(), "trailing bytes in {text}");
    v
}

/// Takes the object's fields; every one must be consumed by `take`.
struct Fields(Vec<(String, J)>);

impl Fields {
    fn of(v: J) -> Self {
        match v {
            J::Obj(f) => Fields(f),
            other => panic!("object expected, got {other:?}"),
        }
    }
    fn take(&mut self, key: &str) -> Option<J> {
        let at = self.0.iter().position(|(k, _)| k == key)?;
        Some(self.0.remove(at).1)
    }
    fn str(&mut self, key: &str) -> String {
        self.opt_str(key).unwrap_or_else(|| panic!("missing {key}"))
    }
    fn opt_str(&mut self, key: &str) -> Option<String> {
        self.take(key).map(|v| match v {
            J::Str(s) => s,
            other => panic!("{key}: {other:?}"),
        })
    }
    fn done(self) {
        assert!(self.0.is_empty(), "unread keys {:?}", self.0);
    }
}

fn num(v: J) -> u64 {
    match v {
        J::Num(n) => n.parse().unwrap(),
        other => panic!("number expected, got {other:?}"),
    }
}

fn margin(v: J) -> MarginSummaryReply {
    let mut f = Fields::of(v);
    let m = MarginSummaryReply {
        account_value: f.str("accountValue"),
        total_ntl_pos: f.str("totalNtlPos"),
        total_raw_usd: f.str("totalRawUsd"),
        total_margin_used: f.str("totalMarginUsed"),
    };
    f.done();
    m
}

fn clearinghouse(text: &str) -> ClearinghouseStateReply {
    let mut f = Fields::of(parse_all(text));
    let ch = ClearinghouseStateReply {
        margin_summary: margin(f.take("marginSummary").unwrap()),
        cross_margin_summary: margin(f.take("crossMarginSummary").unwrap()),
        cross_maintenance_margin_used: f.str("crossMaintenanceMarginUsed"),
        withdrawable: f.str("withdrawable"),
        asset_positions: match f.take("assetPositions").unwrap() {
            // The interpreted values hold no positions (their writer 0x2f06b30 is
            // compared by the clearinghouse packets).
            J::Arr(v) if v.is_empty() => Vec::new(),
            other => panic!("assetPositions {other:?}"),
        },
        time: num(f.take("time").unwrap()),
    };
    f.done();
    ch
}

fn token_values(v: Option<J>) -> Option<BTreeMap<u64, String>> {
    v.map(|v| match v {
        J::Arr(rows) => rows
            .into_iter()
            .map(|row| match row {
                J::Arr(mut pair) if pair.len() == 2 => {
                    let value = match pair.pop().unwrap() {
                        J::Str(s) => s,
                        other => panic!("{other:?}"),
                    };
                    (num(pair.pop().unwrap()), value)
                }
                other => panic!("{other:?}"),
            })
            .collect(),
        other => panic!("{other:?}"),
    })
}

fn spot(text: &str) -> SpotStateReply {
    let mut f = Fields::of(parse_all(text));
    let portfolio_margin_enabled = match f.take("portfolioMarginEnabled") {
        None => false,
        Some(J::Bool(true)) => true,
        other => panic!("portfolioMarginEnabled {other:?}"),
    };
    let balances = match f.take("balances").unwrap() {
        J::Arr(rows) => rows
            .into_iter()
            .map(|row| {
                let mut b = Fields::of(row);
                let r = BalanceReply {
                    coin: b.str("coin"),
                    token: b.take("token").map(num),
                    total: b.str("total"),
                    hold: b.str("hold"),
                    entry_ntl: b.str("entryNtl"),
                    spot_hold: b.opt_str("spotHold"),
                    ltv: b.opt_str("ltv"),
                    borrowed: b.opt_str("borrowed"),
                    supplied: b.opt_str("supplied"),
                };
                b.done();
                r
            })
            .collect(),
        other => panic!("balances {other:?}"),
    };
    let evm_escrows = match f.take("evmEscrows") {
        None => Vec::new(),
        Some(J::Arr(rows)) => rows
            .into_iter()
            .map(|row| {
                let mut e = Fields::of(row);
                let r = EvmEscrowReply {
                    coin: e.str("coin"),
                    token: num(e.take("token").unwrap()),
                    total: e.str("total"),
                };
                e.done();
                r
            })
            .collect(),
        other => panic!("evmEscrows {other:?}"),
    };
    let s = SpotStateReply {
        portfolio_margin_enabled,
        balances,
        evm_escrows,
        portfolio_margin_ratio: f.opt_str("portfolioMarginRatio"),
        token_to_portfolio_borrow_ratio: token_values(f.take("tokenToPortfolioBorrowRatio")),
        token_to_portfolio_supply_ratio: token_values(f.take("tokenToPortfolioSupplyRatio")),
        token_to_available_after_maintenance: token_values(
            f.take("tokenToAvailableAfterMaintenance"),
        ),
    };
    f.done();
    s
}

fn hex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn text(s: &str) -> String {
    String::from_utf8(hex(s)).unwrap()
}

fn addr(s: &str) -> [u8; 20] {
    hex(s.strip_prefix("0x").unwrap()).try_into().unwrap()
}

/// `(case, expected row count or None, reply)` from `vectors.tsv`.
fn vectors(tsv: &str) -> Vec<(&str, Option<usize>, &str)> {
    tsv.lines()
        .skip(1)
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 3, "{line}");
            let rows = (f[1] != "-").then(|| f[1].parse().unwrap());
            (f[0], rows, f[2])
        })
        .collect()
}

fn sub_account_rows(case: &str) -> Vec<SubAccountEntry> {
    let mut out = Vec::new();
    for line in SA_ROWS.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 7, "{line}");
        if f[0] != case {
            continue;
        }
        assert_eq!(f[1].parse::<usize>().unwrap(), out.len(), "{line}");
        let ch = clearinghouse(f[5]);
        // The nested value is the standalone arm-8 reply.
        assert_eq!(clearinghouse_state_json(&ch), f[5]);
        let sp = spot(f[6]);
        assert_eq!(sp.to_json(), f[6]);
        out.push(SubAccountEntry {
            name: text(f[2]),
            sub_account_user: addr(f[3]),
            master: addr(f[4]),
            clearinghouse_state: ch,
            spot_state: sp,
        });
    }
    out
}

fn sub_account2_rows(case: &str) -> Vec<SubAccount2Entry> {
    let mut out = Vec::new();
    for line in SA2_ROWS.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        assert!(f.len() >= 7 && f.len() % 2 == 1, "{line}");
        if f[0] != case {
            continue;
        }
        assert_eq!(f[1].parse::<usize>().unwrap(), out.len(), "{line}");
        let sp = spot(f[6]);
        assert_eq!(sp.to_json(), f[6]);
        let dexes = f[7..]
            .chunks(2)
            .map(|p| {
                let ch = clearinghouse(p[1]);
                assert_eq!(clearinghouse_state_json(&ch), p[1]);
                (text(p[0]), ch)
            })
            .collect();
        out.push(SubAccount2Entry {
            name: text(f[2]),
            sub_account_user: addr(f[3]),
            master: addr(f[4]),
            dex_to_clearinghouse_state: dexes,
            spot_state: sp,
            abstraction: SubAccountAbstraction::from_byte(f[5].parse().unwrap()).unwrap(),
        });
    }
    out
}

fn sub_account2_rows_all() -> Vec<SubAccount2Entry> {
    ["no-dex", "main", "named", "wrapped"]
        .into_iter()
        .flat_map(sub_account2_rows)
        .collect()
}

fn post(snap: InfoStateSnapshot, request: &str) -> String {
    let mut server = InfoApiServer::new(snap);
    let reply = server.handle_post(IpAddr::V4(Ipv4Addr::LOCALHOST), request.as_bytes(), 0.001);
    assert_eq!(reply.status, 200, "{request}: {}", reply.body);
    reply.body
}

const OWNER: [u8; 20] = [0x42; 20];

fn owner_request(kind: &str) -> String {
    format!(r#"{{"type":"{kind}","user":"0x{}"}}"#, "42".repeat(20))
}

#[test]
fn node115_sub_accounts_replies_match_the_writer_and_the_handler() {
    let mut replies = 0;
    let mut rows_seen = 0;
    for (case, count, reply) in vectors(SA_VECTORS) {
        let rows = sub_account_rows(case);
        let rows = count.map(|n| {
            assert_eq!(rows.len(), n, "{case}");
            rows
        });
        rows_seen += rows.as_ref().map_or(0, Vec::len);
        assert_eq!(sub_accounts_json(rows.as_deref()), reply, "{case}");
        let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
        if let Some(rows) = rows {
            snap.sub_accounts.insert(OWNER, rows);
        }
        assert_eq!(post(snap, &owner_request("subAccounts")), reply, "{case}");
        replies += 1;
    }
    assert_eq!((replies, rows_seen), (6, 7));
}

#[test]
fn node115_sub_accounts2_replies_match_the_writer_and_the_handler() {
    let mut replies = 0;
    let mut rows_seen = 0;
    let mut abstractions = std::collections::BTreeSet::new();
    for (case, count, reply) in vectors(SA2_VECTORS) {
        let rows = sub_account2_rows(case);
        let rows = count.map(|n| {
            assert_eq!(rows.len(), n, "{case}");
            rows
        });
        for r in rows.iter().flatten() {
            abstractions.insert(r.abstraction as u8);
        }
        rows_seen += rows.as_ref().map_or(0, Vec::len);
        assert_eq!(sub_accounts2_json(rows.as_deref()), reply, "{case}");
        let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
        if let Some(rows) = rows {
            snap.sub_accounts_2.insert(OWNER, rows);
        }
        assert_eq!(post(snap, &owner_request("subAccounts2")), reply, "{case}");
        replies += 1;
    }
    let pairs: usize = sub_account2_rows_all()
        .iter()
        .map(|r| r.dex_to_clearinghouse_state.len())
        .sum();
    assert_eq!((replies, rows_seen, pairs), (6, 7, 8));
    // All five abstraction bytes, including the omitted 0, are exercised.
    assert_eq!(
        abstractions.into_iter().collect::<Vec<_>>(),
        [0, 1, 2, 3, 4]
    );
}

#[test]
fn abstraction_bytes_above_four_are_not_names() {
    assert_eq!(SubAccountAbstraction::from_byte(5), None);
    assert_eq!(
        (0..=4)
            .map(|b| SubAccountAbstraction::from_byte(b).unwrap().wire_name())
            .collect::<Vec<_>>(),
        [
            "default",
            "disabled",
            "dexAbstraction",
            "portfolioMargin",
            "unifiedAccount"
        ]
    );
}

/// Every nested arm-8 value of both packets (7 subAccounts rows, 8 subAccounts2 DEX pairs).
fn all_clearinghouse_values() -> Vec<&'static str> {
    let mut out: Vec<&str> = SA_ROWS
        .lines()
        .skip(1)
        .map(|l| l.split('\t').nth(5).unwrap())
        .collect();
    for line in SA2_ROWS.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        out.extend(f[7..].chunks(2).map(|p| p[1]));
    }
    out
}

/// Every nested arm-9 value of both packets (7 + 7 rows).
fn all_spot_values() -> Vec<&'static str> {
    SA_ROWS
        .lines()
        .skip(1)
        .map(|l| l.split('\t').nth(6).unwrap())
        .chain(
            SA2_ROWS
                .lines()
                .skip(1)
                .map(|l| l.split('\t').nth(6).unwrap()),
        )
        .collect()
}

/// The handler's `clearinghouseState` answer is the arm-8 value: the row writers call the
/// same `0x2f13fb0` that arm 8 (`0x2efa180`, call at `0x2efa1d1`) calls.
#[test]
fn node115_clearinghouse_state_values_match_the_handler() {
    let values = all_clearinghouse_values();
    assert_eq!(values.len(), 15);
    for value in &values {
        let ch = clearinghouse(value);
        let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
        snap.clearinghouse_states.insert(
            OWNER,
            PerpClearinghouseSummary {
                margin_summary: ch.margin_summary,
                cross_margin_summary: ch.cross_margin_summary,
                cross_maintenance_margin_used: ch.cross_maintenance_margin_used,
                withdrawable: ch.withdrawable,
                time: ch.time,
            },
        );
        assert_eq!(post(snap, &owner_request("clearinghouseState")), *value);
    }
    // A user without an account: the values of an empty one, at the exchange time. The
    // first subAccounts row is a fresh sub-account at time 0.
    let snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 0);
    assert_eq!(post(snap, &owner_request("clearinghouseState")), values[0]);
}

/// The handler's `spotClearinghouseState` answer is the arm-9 value: the row writers reach
/// the same `0x2f0eb30` that arm 9 (`0x2efe550`, call at `0x2efe5a1`) calls.
#[test]
fn node115_spot_state_values_match_the_handler() {
    let values = all_spot_values();
    assert_eq!(values.len(), 14);
    for value in &values {
        let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
        snap.spot_states.insert(OWNER, spot(value));
        assert_eq!(post(snap, &owner_request("spotClearinghouseState")), *value);
    }
    // A user without balances; the first subAccounts row has none.
    let snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    assert_eq!(
        post(snap, &owner_request("spotClearinghouseState")),
        values[0]
    );
    assert_eq!(values[0], r#"{"balances":[]}"#);
}
