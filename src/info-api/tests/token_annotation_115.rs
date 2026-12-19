//! The info-api answer to `tokenAnnotation` against node #115. `replay.py` of
//! `RE-015-i3921-token-annotation-115` ran the request closure `0x2a40320` from the #115 ELF (token
//! count at exchange `+0xb8`, token class `0x3c07600`, 0x158-byte token rows with the annotation
//! at `+0x80`, the clone `0x2f04f70`) on five token rows with annotations on tokens 0..3, over nine
//! states (excluded-token sets, token -> outcome links, the timed path), and handed each result to
//! the #115 reply selector `0x2f00c30` with reply tag 0x30: status and body bytes in `vectors.tsv`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoHttpResponse, InfoStateSnapshot};
use info_api::response::extended::AssetAnnotationSnapshot;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-015-i3921-token-annotation-115/vectors.tsv");
const OBSERVATIONS: &str =
    include_str!("../../../research/work-items/RE-015-i3921-token-annotation-115/observations.txt");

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

/// The tokens whose class replay.py's state makes non-zero (excluded or outcome-linked).
fn hidden(state: &str) -> BTreeSet<u32> {
    match state {
        "plain" | "timed, lag threshold 0" | "timed, lag threshold 5" => BTreeSet::new(),
        "excluded leaf {1,3}" => [1, 3].into(),
        "excluded height 1 {0,2,3}" => [0, 2, 3].into(),
        "token 2 -> outcome 7, no outcomes"
        | "token 2 -> outcome 7, outcome 7 present"
        | "token 2 -> outcome 7, outcome 8 present" => [2].into(),
        "token 4 -> outcome 7, outcome 7 present" => [4].into(),
        s => panic!("state {s}"),
    }
}

/// The state replay.py modelled, in info-api's terms.
fn snapshot(state: &str) -> InfoStateSnapshot {
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    let a = &mut snap.token_annotations;
    a.insert(
        0,
        annotation(
            "Stablecoin",
            "USD \"coin\"",
            &["usd", "stable"],
            Some("USDC"),
        ),
    );
    a.insert(1, annotation("", "", &[], None));
    a.insert(2, annotation("x", "y\n", &[], Some("")));
    a.insert(3, annotation("AI", "desc", &["k1"], None));
    snap.hidden_tokens = hidden(state);
    snap
}

fn post(snap: InfoStateSnapshot, body: &str) -> InfoHttpResponse {
    InfoApiServer::new(snap).handle_post(IpAddr::V4(Ipv4Addr::LOCALHOST), body.as_bytes(), 0.001)
}

#[test]
fn node115_token_annotation_vectors_match_handler() {
    let mut lines = VECTORS.lines();
    assert_eq!(lines.next(), Some("state\ttoken\tresult\tstatus\tbody"));
    let (mut some, mut none, mut hidden_annotated) = (0, 0, 0);
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 5, "{line}");
        let req = format!(r#"{{"type":"tokenAnnotation","token":{}}}"#, f[1]);
        let out = post(snapshot(f[0]), &req);
        assert_eq!(out.status.to_string(), f[3], "{line}: {}", out.body);
        assert_eq!(out.body, f[4], "{line}");
        match f[2] {
            "Some" => some += 1,
            "None" => none += 1,
            r => panic!("result {r}"),
        }
        let token: u64 = f[1].parse().unwrap();
        if token < 4 && hidden(f[0]).contains(&(token as u32)) {
            hidden_annotated += 1;
        }
    }
    assert_eq!((some, none, hidden_annotated), (28, 62, 8));
}

/// The rule is the closure's, read from #115 bytes: the count bound, the class test and the
/// absent annotation, all answered 200 `null`.
#[test]
fn node115_rule_anchors() {
    for anchor in [
        "0x2a40466 483bb5b8000000 cmp rsi, qword ptr [rbp + 0xb8]",
        "0x2a40476 ff154c4aaa03 call qword ptr [rip + 0x3aa4a4c] ; token class 0x3c07600",
        "0x2a40b2f 4c39a40880000000 cmp qword ptr [rax + rcx + 0x80], r12",
        "0x29745b3 41bd30000000 mov r13d, 0x30",
        "poll inner None    -> out equals the inner result",
        "control class: one-outcome inc al -> nop nop: rejected",
    ] {
        assert!(OBSERVATIONS.contains(anchor), "{anchor}");
    }
    // tokenConciseAnnotations skips the same tokens (iterator 0x294cb00, packets
    // RE-004-i3908-b17-balance-row-and-token-extras and RE-012-info-token-annotations-115).
    let out = post(
        snapshot("excluded leaf {1,3}"),
        r#"{"type":"tokenConciseAnnotations"}"#,
    );
    assert_eq!(out.status, 200);
    assert!(out.body.starts_with("[[0,") && out.body.contains("],[2,"), "{}", out.body);
    assert!(!out.body.contains("[1,") && !out.body.contains("[3,"), "{}", out.body);
    let all = post(snapshot("plain"), r#"{"type":"tokenConciseAnnotations"}"#);
    assert!(all.body.contains("[1,") && all.body.contains("[3,"), "{}", all.body);
}
