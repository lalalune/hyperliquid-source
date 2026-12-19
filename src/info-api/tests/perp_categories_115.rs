//! The info-api answers to `perpCategories` and `perpConciseAnnotations` against node #115.
//! `replay.py` of `RE-015-i3921-perp-categories-115` ran the readers `0x2cf9fd0` and `0x2cfa1e0`
//! from the #115 ELF (the zip of the annotation store with the PerpDexs registry, the iterators
//! `0x22b45c0` / `0x22b5990`, the sorts, the reductions and the VecDeque or BTreeMap builders) on
//! eleven states, and handed each result to the #115 reply selector `0x2f00c30` with reply tags
//! 0x2e and 0x2f: status and body bytes in `vectors.tsv`; the states' annotation entries in
//! `inputs.tsv`.
//!
//! info-api has no registry and no per-DEX store: `perp_annotations` holds one annotation per
//! coin. Each state's snapshot gets the entries of the store rows #115 pairs with a registry row,
//! inserted in store order (so a later entry for the same coin replaces an earlier one, as #115's
//! reduction keeps the last). A state with an entry whose asset names no perp (#115 writes the
//! empty coin) has no info-api counterpart; it is counted, not compared.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot};
use info_api::response::extended::AssetAnnotationSnapshot;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-015-i3921-perp-categories-115/vectors.tsv");
const INPUTS: &str =
    include_str!("../../../research/work-items/RE-015-i3921-perp-categories-115/inputs.tsv");

fn unhex(s: &str) -> String {
    let bytes: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    String::from_utf8(bytes).unwrap()
}

/// state -> (entries as (coin, annotation) in store order, or None if one is unresolved).
fn states() -> BTreeMap<String, Option<Vec<(String, AssetAnnotationSnapshot)>>> {
    let mut lines = INPUTS.lines();
    assert_eq!(
        lines.next(),
        Some("state\trow\tasset\tcoin\tcategory\tdescription\tdisplayName\tkeywords")
    );
    let mut out: BTreeMap<String, Option<Vec<_>>> = BTreeMap::new();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 8, "{line}");
        let entry = out
            .entry(f[0].to_string())
            .or_insert_with(|| Some(Vec::new()));
        match f[3] {
            "-" => continue, // a store row #115 does not pair with a registry row
            "?" => *entry = None,
            coin => {
                let ann = AssetAnnotationSnapshot {
                    category: unhex(f[4]),
                    description: unhex(f[5]),
                    display_name: (f[6] != "-").then(|| unhex(f[6])),
                    keywords: if f[7] == "-" {
                        Vec::new()
                    } else {
                        f[7].split(',').map(unhex).collect()
                    },
                };
                if let Some(v) = entry.as_mut() {
                    v.push((unhex(coin), ann));
                }
            }
        }
    }
    out
}

fn post(snap: InfoStateSnapshot, kind: &str) -> (u16, String) {
    let body = format!(r#"{{"type":"{kind}"}}"#);
    let out = InfoApiServer::new(snap).handle_post(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        body.as_bytes(),
        0.001,
    );
    (out.status, out.body)
}

#[test]
fn node115_perp_category_and_concise_vectors_match_handler() {
    let states = states();
    let mut lines = VECTORS.lines();
    assert_eq!(lines.next(), Some("kind\tstate\tcoins\tstatus\tbody"));
    let (mut compared, mut skipped) = (0, 0);
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 5, "{line}");
        // A state without entries (the empty store) is absent from inputs.tsv.
        let Some(entries) = states.get(f[1]).cloned().unwrap_or(Some(Vec::new())) else {
            assert!(f[4].starts_with(r#"[["","#), "{line}");
            skipped += 1;
            continue;
        };
        let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
        for (coin, ann) in entries {
            snap.perp_annotations.insert(coin, ann);
        }
        let (status, body) = post(snap, f[0]);
        assert_eq!(status.to_string(), f[3], "{line}");
        assert_eq!(body, f[4], "{} {}", f[0], f[1]);
        compared += 1;
    }
    assert_eq!((compared, skipped), (18, 4));
}

/// A category stored for a coin without an annotation is not an answer of #115: the reader
/// `0x2cf9fd0` walks the annotation store only.
#[test]
fn perp_categories_lists_only_annotated_coins() {
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    snap.perp_annotations.insert(
        "ETH".into(),
        AssetAnnotationSnapshot {
            category: "L1".into(),
            description: "d".into(),
            display_name: None,
            keywords: Vec::new(),
        },
    );
    assert_eq!(
        post(snap, "perpCategories"),
        (200, r#"[["ETH","L1"]]"#.into())
    );
    let empty = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    assert_eq!(post(empty, "perpCategories"), (200, "[]".into()));
}
