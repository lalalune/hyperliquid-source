//! The info-api answer to `tokenConciseAnnotations` against node #115. `replay.py` of
//! `RE-015-i3921-token-concise-annotations-115` ran the reader `0x2cfa3f0` from the #115 ELF (the
//! collector `0x2381930`, the iterator `0x294cb00` with the token class `0x3c07600` and the concise
//! copy `0x2f05140`, the sorts, the reduction `0x231a970`, the VecDeque or BTreeMap builder) on
//! token indexes over the states of `RE-015-i3921-token-annotation-115`, and handed each result to
//! the #115 reply selector `0x2f00c30` with reply tag 0x31: status and body bytes in `vectors.tsv`.
//!
//! info-api has no token index: its `token_annotations` map stands for the annotated tokens the
//! index lists, so each vector's snapshot holds exactly those.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot};
use info_api::response::extended::AssetAnnotationSnapshot;

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-015-i3921-token-concise-annotations-115/vectors.tsv"
);

/// The four annotations of the token-annotation replay, by pattern.
fn annotation(pattern: u32) -> AssetAnnotationSnapshot {
    let (category, description, keywords, display): (&str, &str, &[&str], Option<&str>) =
        match pattern {
            0 => ("Stablecoin", "USD \"coin\"", &["usd", "stable"], Some("USDC")),
            1 => ("", "", &[], None),
            2 => ("x", "y\n", &[], Some("")),
            _ => ("AI", "desc", &["k1"], None),
        };
    AssetAnnotationSnapshot {
        category: category.into(),
        description: description.into(),
        display_name: display.map(Into::into),
        keywords: keywords.iter().map(|k| k.to_string()).collect(),
    }
}

/// (token rows, hidden tokens) of each replay.py state.
fn state(name: &str) -> (u32, BTreeSet<u32>) {
    match name {
        "plain" => (5, BTreeSet::new()),
        "excluded leaf {1,3}" => (5, [1, 3].into()),
        "excluded height 1 {0,2,3}" => (5, [0, 2, 3].into()),
        "token 2 -> outcome 7, outcome 7 present" | "token 2 -> outcome 7, no outcomes" => {
            (5, [2].into())
        }
        s if s.starts_with("plain, ") => {
            let n: u32 = s.split(' ').nth(1).unwrap().parse().unwrap();
            (n, BTreeSet::new())
        }
        s => panic!("state {s}"),
    }
}

#[test]
fn node115_token_concise_annotation_vectors_match_handler() {
    let mut lines = VECTORS.lines();
    assert_eq!(lines.next(), Some("state\tindex\trows\tstatus\tbody"));
    let (mut compared, mut panics, mut trees) = (0, 0, 0);
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 5, "{line}");
        if f[2].starts_with("unwrap_failed") {
            // An index entry past the token rows: #115 panics (unwrap_failed, l1/src/spot_meta.rs); a
            // well-formed state never has one, and info-api has no index to hold it.
            panics += 1;
            continue;
        }
        trees += usize::from(f[2].ends_with("(BTreeMap)"));
        let (count, hidden) = state(f[0]);
        let wide = f[0].starts_with("plain, ");
        let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
        for tok in f[1].split(',').filter(|t| !t.is_empty()) {
            let tok: u32 = tok.parse().unwrap();
            assert!(tok < count, "{line}");
            if wide || tok < 4 {
                snap.token_annotations.insert(tok, annotation(tok % 4));
            }
        }
        snap.hidden_tokens = hidden;
        let out = InfoApiServer::new(snap).handle_post(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            br#"{"type":"tokenConciseAnnotations"}"#,
            0.001,
        );
        assert_eq!(out.status.to_string(), f[3], "{line}");
        assert_eq!(out.body, f[4], "{line}");
        compared += 1;
    }
    assert_eq!((compared, panics, trees), (13, 1, 2));
}
