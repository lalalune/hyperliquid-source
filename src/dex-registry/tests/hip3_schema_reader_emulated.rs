//! Replays the node #115 rmp-serde `Hip3Schema` reader `0x1af49d0` against
//! `schema_reader::read_hip3_schema`.
//!
//! Every row of `oracle.tsv` was produced by running the reader and all the
//! functions it reaches from the pinned binary in the offline interpreter
//! (packet `research/work-items/RE-007-i3920-hip3-schema-reader`): the input,
//! the bytes it consumed and the decoded record or error.

use dex_registry::{
    format_address_hex,
    schema::Hip3Schema,
    schema_reader::{read_hip3_schema, ReadError},
};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-007-i3920-hip3-schema-reader/oracle.tsv");

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn addr(a: &[u8; 20]) -> String {
    format_address_hex(a)[2..].to_string()
}

fn render_ok(s: &Hip3Schema) -> String {
    let opt = |a: &Option<[u8; 20]>| a.as_ref().map_or("-".to_string(), addr);
    let oi: Vec<String> = s.asset_to_oi_cap.iter().map(|(k, v)| format!("{k}:{v}")).collect();
    let sub: Vec<String> = s
        .sub_deployers
        .permissions
        .iter()
        .map(|(action, set)| {
            let keys: Vec<String> = set.iter().map(addr).collect();
            format!("{}:{}", *action as u8, keys.join("+"))
        })
        .collect();
    format!(
        "ok name={} full={} dep={} orc={} fee={} oi={} sub={}",
        lower(s.name.as_bytes()),
        lower(s.full_name.as_bytes()),
        addr(&s.deployer),
        opt(&s.oracle_updater),
        opt(&s.fee_recipient),
        oi.join(";"),
        sub.join(";")
    )
}

fn render(result: &Result<Hip3Schema, ReadError>) -> String {
    const EOF: &str = "io kind=37";
    const FILL: &str = "failed to fill whole buffer";
    match result {
        Ok(s) => render_ok(s),
        Err(ReadError::InvalidMarkerRead) => format!("err0 {EOF} {FILL}"),
        Err(ReadError::InvalidDataRead { message: true }) => format!("err1 {EOF} {FILL}"),
        Err(ReadError::InvalidDataRead { message: false }) => format!("err1 {EOF}"),
        Err(ReadError::TypeMismatch { marker, len }) => match len {
            Some(n) => format!("err2 marker={marker:02x} n={n}"),
            None => format!("err2 marker={marker:02x}"),
        },
        Err(ReadError::LengthMismatch(n)) => format!("err4 {n}"),
        Err(ReadError::Syntax(text)) => format!("err6 {text}"),
        Err(ReadError::Utf8 { valid_up_to, error_len }) => format!(
            "err7 valid_up_to={valid_up_to} error_len={}",
            error_len.map_or("-".to_string(), |n| n.to_string())
        ),
        Err(ReadError::Unmodeled(what)) => panic!("unmodeled path {what}"),
    }
}

fn rows() -> Vec<(&'static str, Vec<u8>, usize, &'static str)> {
    ORACLE
        .lines()
        .skip(1)
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 4, "{line}");
            (f[0], hex(f[1]), f[2].parse().unwrap(), f[3])
        })
        .collect()
}

#[test]
fn every_oracle_row_replays() {
    let rows = rows();
    assert_eq!(rows.len(), 1792);
    let mut failures = Vec::new();
    for (name, input, consumed, expected) in &rows {
        let got = read_hip3_schema(input);
        let text = render(&got.result);
        if got.consumed != *consumed || text != *expected {
            failures.push(format!(
                "{name}: consumed {} vs {consumed}\n  got  {text}\n  want {expected}",
                got.consumed
            ));
        }
    }
    assert!(failures.is_empty(), "{} rows differ:\n{}", failures.len(), failures.join("\n"));
}

#[test]
fn oracle_covers_each_rule() {
    let rows = rows();
    let has = |prefix: &str, needle: &str| {
        rows.iter().any(|(n, _, _, r)| n.starts_with(prefix) && r.contains(needle))
    };
    // Required fields, defaulted fields, duplicate keys, the alias, array bounds.
    assert!(has("map-missing-name", "missing field `name`"));
    assert!(has("map-missing-sub_deployers", "ok "));
    assert!(has("map-duplicate-alias", "duplicate field `fee_recipient`"));
    assert!(has("valid1-map-alias", "ok "));
    assert!(has("array-len4", "invalid length 4"));
    assert!(has("array-len5", "ok "));
    assert!(has("array-len8", "err4 7"));
    assert!(has("unknown-key-intkey200", "ok "));
    assert!(has("sub-action-setFeeScale", "ok "));
    assert!(has("sub-alias-dup", "duplicate key"));
    assert!(has("oi-array-dup", "duplicate key"));
    assert!(has("truncated1-array-3", "err1 io kind=37"));
}

/// Altered readers must disagree with the binary on at least one row each.
#[test]
fn altered_models_are_rejected() {
    let rows = rows();
    let rejected = |rule: &dyn Fn(&str) -> Option<String>| {
        rows.iter().any(|(name, _, _, expected)| {
            rule(name).is_some_and(|predicted| predicted != *expected)
        })
    };
    // Option fields required in map form, as `name` is.
    assert!(rejected(&|name| {
        (name == "map-missing-oracle_updater").then(|| "err6 missing field `oracle_updater`".into())
    }));
    // No excess check after a 7-field array.
    assert!(rejected(&|name| (name == "array-len8").then(|| "ok".into())));
    // No `setFeeScale` alias.
    assert!(rejected(&|name| {
        (name == "sub-action-setFeeScale").then(|| "err6 unknown variant `setFeeScale`".into())
    }));
    // Keys compared case-insensitively: `Name` would be a duplicate of `name`.
    assert!(rejected(&|name| {
        (name == "unknown-key-case").then(|| "err6 duplicate field `name`".into())
    }));
    // Every address string must carry the 0x prefix.
    assert!(rejected(&|name| {
        (name == "address-deployer-noprefix").then(|| "err6 invalid length 40".into())
    }));
}
