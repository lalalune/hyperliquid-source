//! The info-api answer to `perpAnnotation` against node #115. `replay.py` of
//! `RE-015-i3921-perp-annotation-115` ran the query `0x297bfa0` from the #115 ELF (char searcher
//! `0x43cd290`, `PerpDexs::get_by_name` `0x446af70`, `PerpDex::parse_perp` `0x421a8b0`, the
//! annotation-store search and clone) on a registry with the main DEX (BTC, ETH, SOL), `abc`
//! (abc:FOO, abc:BAR, abc:x:y) and `xyz` (xyz:QQ), handed each accepted result to the #115 reply
//! selector `0x2f00c30` (status and body bytes in `vectors.tsv`), and answered each refusal
//! with the service error reply (500 `null`).

use std::net::{IpAddr, Ipv4Addr};

use global_constants::ChainName;
use info_api::handler::{
    perp_coin_refused, InfoApiServer, InfoHttpResponse, InfoStateSnapshot, PerpMetaEntry,
};
use info_api::response::extended::AssetAnnotationSnapshot;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-015-i3921-perp-annotation-115/vectors.tsv");
const OBSERVATIONS: &str =
    include_str!("../../../research/work-items/RE-015-i3921-perp-annotation-115/observations.txt");

fn annotation(
    category: &str,
    description: &str,
    keywords: &[&str],
    display: Option<&str>,
) -> AssetAnnotationSnapshot {
    AssetAnnotationSnapshot {
        category: category.into(),
        description: description.into(),
        display_name: display.map(Into::into),
        keywords: keywords.iter().map(|k| k.to_string()).collect(),
    }
}

fn perp(name: &str) -> PerpMetaEntry {
    PerpMetaEntry {
        name: name.into(),
        sz_decimals: 0,
        max_leverage: 1,
        margin_table_id: 1,
        only_isolated: false,
        is_delisted: false,
        ..PerpMetaEntry::default()
    }
}

/// The state replay.py modelled, in info-api's terms.
fn snapshot() -> InfoStateSnapshot {
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    snap.perp_dexs = vec![String::new(), "abc".into(), "xyz".into()];
    snap.perp_universe = ["BTC", "ETH", "SOL"].into_iter().map(perp).collect();
    snap.perp_dex_coins.insert(
        "abc".into(),
        vec!["abc:FOO".into(), "abc:BAR".into(), "abc:x:y".into()],
    );
    snap.perp_dex_coins
        .insert("xyz".into(), vec!["xyz:QQ".into()]);
    let a = &mut snap.perp_annotations;
    a.insert(
        "BTC".into(),
        annotation(
            "Layer 1",
            "Bitcoin \"digital gold\"",
            &["pow", "store"],
            Some("BTC"),
        ),
    );
    a.insert("SOL".into(), annotation("", "", &[], None));
    a.insert("abc:FOO".into(), annotation("x", "y\n", &[], Some("")));
    a.insert("abc:BAR".into(), annotation("AI", "desc", &["k1"], None));
    snap
}

fn post(snap: InfoStateSnapshot, coin: &str) -> InfoHttpResponse {
    let body = format!(r#"{{"type":"perpAnnotation","coin":"{coin}"}}"#);
    InfoApiServer::new(snap).handle_post(IpAddr::V4(Ipv4Addr::LOCALHOST), body.as_bytes(), 0.001)
}

#[test]
fn node115_perp_annotation_vectors_match_handler() {
    let mut lines = VECTORS.lines();
    assert_eq!(lines.next(), Some("coin\tresult\tstatus\tbody"));
    let (mut some, mut none, mut refused) = (0, 0, 0);
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 4, "{line}");
        let out = post(snapshot(), f[0]);
        assert_eq!(out.status.to_string(), f[2], "{line}: {}", out.body);
        assert_eq!(out.body, f[3], "{line}");
        assert_eq!(
            perp_coin_refused(&snapshot(), f[0]),
            f[1].starts_with("Err"),
            "{line}"
        );
        match f[1] {
            "Ok(Some)" => some += 1,
            "Ok(None)" => none += 1,
            r if r.starts_with("Err 0x") => {
                assert_eq!(out, InfoHttpResponse::service_error(), "{line}");
                refused += 1;
            }
            r => panic!("result {r}"),
        }
    }
    assert_eq!((some, none, refused), (4, 3, 13));
}

/// The rule is the query's, read from #115 bytes: the bound, the first `:` and the whole-coin
/// compare.
#[test]
fn node115_rule_anchors() {
    for anchor in [
        "0x297bfbf 4983fc65 cmp r12, 0x65",
        "0x297bff8 48b83a0000003a000000 movabs rax, 0x3a0000003a",
        "0x297c074 ff153ea9b603 call qword ptr [rip + 0x3b6a93e] ; PerpDex::parse_perp 0x421a8b0",
        "query 'abc:x:y'                -> Ok(None); reply 200 null",
        "query 'BTC' with an empty annotation store -> panic",
        "poll inner Err 0x68  -> out equals the inner result",
    ] {
        assert!(OBSERVATIONS.contains(anchor), "{anchor}");
    }
    // The bound holds even for a registered coin: 100 bytes are looked up, 101 fail (0x158).
    let mut snap = snapshot();
    for n in [100, 101] {
        let coin = "q".repeat(n);
        snap.perp_universe.push(perp(&coin));
        snap.perp_annotations
            .insert(coin.clone(), annotation("long", "", &[], None));
    }
    assert_eq!(post(snap.clone(), &"q".repeat(100)).status, 200);
    assert_eq!(
        post(snap, &"q".repeat(101)),
        InfoHttpResponse::service_error()
    );
    // A DEX that is registered but lists no coin refuses all of them; an unregistered DEX
    // refuses even a coin listed for it.
    let mut snap = snapshot();
    snap.perp_dex_coins
        .insert("nope".into(), vec!["nope:BTC".into()]);
    assert_eq!(
        post(snap.clone(), "nope:BTC"),
        InfoHttpResponse::service_error()
    );
    snap.perp_dexs.push("nope".into());
    assert_eq!(post(snap.clone(), "nope:BTC").status, 200);
    snap.perp_dex_coins.remove("nope");
    assert_eq!(post(snap, "nope:BTC"), InfoHttpResponse::service_error());
}
