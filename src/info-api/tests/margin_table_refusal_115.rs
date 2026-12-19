//! The info-api answer to `marginTable` against node #115. `replay.py` of
//! `RE-015-i3921-margin-table-refusal-115` ran the query `0x297c430` with the registry lookup
//! `0x446af70` and the custom-map search `0x4556c50` from the #115 ELF on a registry with the
//! main DEX (custom ids {50, 60}), `abc` ({52, 55, 70, 80, 90}) and `xyz` (none), and the outer
//! future `0x2968470`, which refuses a name of 101 bytes or more. Every failure reaches the
//! service's error join and is answered 500 `null` (RE-015-i3921-dex-refusal-115).

use std::net::{IpAddr, Ipv4Addr};

use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoHttpResponse, InfoStateSnapshot};
use info_api::response::extended::{
    builtin_margin_table, MarginTableSnapshot, MarginTierEntry, FIRST_CUSTOM_MARGIN_TABLE_ID,
};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-015-i3921-margin-table-refusal-115/vectors.tsv");
const OBSERVATIONS: &str = include_str!(
    "../../../research/work-items/RE-015-i3921-margin-table-refusal-115/observations.txt"
);

const MAPS: [(&str, &[u32]); 3] = [
    ("", &[50, 60]),
    ("abc", &[52, 55, 70, 80, 90]),
    ("xyz", &[]),
];

fn custom(dex: &str, id: u32) -> MarginTableSnapshot {
    MarginTableSnapshot {
        description: format!("{dex}-{id}"),
        margin_tiers: vec![
            MarginTierEntry {
                lower_bound: "0.0".into(),
                max_leverage: 20,
            },
            MarginTierEntry {
                lower_bound: "500000.0".into(),
                max_leverage: 10,
            },
        ],
    }
}

fn snapshot() -> InfoStateSnapshot {
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    snap.perp_dexs = vec![String::new(), "abc".to_string(), "xyz".to_string()];
    for (dex, ids) in MAPS {
        for &id in ids {
            snap.margin_tables
                .insert((dex.to_string(), id), custom(dex, id));
        }
    }
    // Stored tables below 50 are never read: 0x297c430 resolves them as built-ins.
    snap.margin_tables.insert((String::new(), 7), custom("", 7));
    snap.margin_tables
        .insert(("abc".to_string(), 49), custom("abc", 49));
    snap
}

fn post(dex: &str, id: u32) -> InfoHttpResponse {
    let body = format!(r#"{{"type":"marginTable","dex":"{dex}","id":{id}}}"#);
    InfoApiServer::new(snapshot()).handle_post(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        body.as_bytes(),
        0.001,
    )
}

#[test]
fn node115_margin_table_vectors_match_handler() {
    let mut lines = VECTORS.lines();
    assert_eq!(lines.next(), Some("dex_case\tdex\tid\tresult\trow"));
    let (mut ok, mut refused) = (0, 0);
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 5, "{line}");
        let (dex, id): (&str, u32) = (f[1], f[2].parse().unwrap());
        let out = post(dex, id);
        match f[3] {
            "Ok(Ok)" => {
                let want = if id < FIRST_CUSTOM_MARGIN_TABLE_ID {
                    builtin_margin_table(id)
                } else {
                    custom(dex, id)
                };
                assert_eq!(out.status, 200, "{line}: {}", out.body);
                assert_eq!(out.body, want.to_json(), "{line}");
                ok += 1;
            }
            r if r.starts_with("Err 0x156") || r.starts_with("Ok(Err 0x16a") => {
                assert_eq!(out, InfoHttpResponse::service_error(), "{line}");
                refused += 1;
            }
            r => panic!("result {r}"),
        }
    }
    assert_eq!((ok, refused), (15, 40));
}

/// The outer future refuses 101 bytes before the query (0x158); 100 bytes reach the query.
#[test]
fn node115_name_bound_of_the_outer_future() {
    assert!(OBSERVATIONS.contains("0x29684b4 4983fc65 cmp r12, 0x65"));
    assert!(OBSERVATIONS
        .contains("poll name 101 bytes, inner Ok(Ok)         -> no inner poll; out 1,0,tag 0x158"));
    assert!(OBSERVATIONS.contains(
        "poll name 100 bytes, inner Ok(Ok)         -> inner polled (box id 77); out equals the inner result"
    ));
    let long = "q".repeat(101);
    let mut snap = snapshot();
    snap.perp_dexs.push(long.clone());
    snap.margin_tables
        .insert((long.clone(), 50), custom(&long, 50));
    let body = format!(r#"{{"type":"marginTable","dex":"{long}","id":50}}"#);
    let out = InfoApiServer::new(snap).handle_post(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        body.as_bytes(),
        0.001,
    );
    assert_eq!(out, InfoHttpResponse::service_error());
}

#[test]
fn builtin_tables() {
    assert_eq!(
        builtin_margin_table(0).to_json(),
        r#"{"description":"","marginTiers":[]}"#
    );
    assert_eq!(
        builtin_margin_table(7).to_json(),
        r#"{"description":"","marginTiers":[{"lowerBound":"0.0","maxLeverage":7}]}"#
    );
    assert_eq!(
        builtin_margin_table(49).to_json(),
        r#"{"description":"","marginTiers":[{"lowerBound":"0.0","maxLeverage":49}]}"#
    );
    assert!(OBSERVATIONS.contains("0x297c476 83fd32 cmp ebp, 0x32"));
    assert_eq!(FIRST_CUSTOM_MARGIN_TABLE_ID, 50);
    // An absent dex is the main DEX; a mistyped id is the parser's 422.
    let mut server = InfoApiServer::new(snapshot());
    let out = server.handle_post(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        br#"{"type":"marginTable","id":60}"#,
        0.001,
    );
    assert_eq!(out.body, custom("", 60).to_json());
    let out = server.handle_post(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        br#"{"type":"marginTable","dex":"","id":"60"}"#,
        0.001,
    );
    assert_eq!(out.status, 422);
}
