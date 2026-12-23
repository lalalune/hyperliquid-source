//! The info-api answer to a `meta`, `clearinghouseState` or `subAccounts` request whose DEX name
//! node #115 refuses. `replay.py` of `RE-015-i3921-dex-refusal-115` ran the three #115 readers
//! (`0x297b760`, `0x297bb50`, `0x297acc0`) and the registry lookup `0x446af70` on a registry with
//! the HIP-3 names `abc` and `xyz` and recorded which names fail (`vectors.tsv`). A failure
//! reaches the handler as service tag 0x39 and is answered with status 500 and body `null`
//! (`0x2b92590` tag 4 -> `0x2e4a270`, also interpreted there).

use std::net::{IpAddr, Ipv4Addr};

use global_constants::ChainName;
use info_api::handler::{
    dex_name_refused, InfoApiServer, InfoHttpResponse, InfoStateSnapshot, MAX_DEX_NAME_LEN,
    SERVICE_ERROR_BODY,
};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-015-i3921-dex-refusal-115/vectors.tsv");
const OBSERVATIONS: &str =
    include_str!("../../../research/work-items/RE-015-i3921-dex-refusal-115/observations.txt");

const USER: &str = "0x5ac99df645f3414876c816caa18b2d234024b487";

fn snapshot() -> InfoStateSnapshot {
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    // The registry of the replay: main (empty name), then the HIP-3 names.
    snap.perp_dexs = vec![String::new(), "abc".to_string(), "xyz".to_string()];
    snap
}

fn request(kind: &str, dex: Option<&str>) -> String {
    let mut fields = vec![format!(r#""type":"{kind}""#)];
    if kind != "meta" {
        fields.push(format!(r#""user":"{USER}""#));
    }
    if let Some(dex) = dex {
        fields.push(format!(r#""dex":"{dex}""#));
    }
    format!("{{{}}}", fields.join(","))
}

fn post(kind: &str, dex: Option<&str>) -> InfoHttpResponse {
    let mut server = InfoApiServer::new(snapshot());
    server.handle_post(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        request(kind, dex).as_bytes(),
        0.001,
    )
}

struct Vector<'a> {
    kind: &'a str,
    case: &'a str,
    dex: &'a str,
    ok: bool,
}

fn vectors() -> Vec<Vector<'static>> {
    let mut lines = VECTORS.lines();
    assert_eq!(lines.next(), Some("kind\tcase\tdex\tresult\trow"));
    lines
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 5, "{line}");
            let ok = match f[3] {
                "Ok" => true,
                r if r.starts_with("Err 0x156") || r.starts_with("Err 0x158") => false,
                r => panic!("result {r}"),
            };
            Vector {
                kind: f[0],
                case: f[1],
                dex: f[2],
                ok,
            }
        })
        .collect()
}

#[test]
fn node115_error_reply_is_status_500_with_json_null() {
    let line = OBSERVATIONS
        .lines()
        .find(|l| l.starts_with("respond tag 4 status 500 ->"))
        .expect("error reply observation");
    assert!(line.contains("status 500 header 0/29"), "{line}");
    assert!(line.contains("'application/json' body 'null'"), "{line}");
    assert_eq!(SERVICE_ERROR_BODY, "null");
    assert_eq!(
        InfoHttpResponse::service_error(),
        InfoHttpResponse {
            status: 500,
            body: "null".to_string()
        }
    );
}

/// Every name the #115 readers refuse is answered 500 `null`; every name they accept gets the
/// same 200 answer as the main DEX.
#[test]
fn node115_dex_refusal_matches_handler() {
    let vectors = vectors();
    assert_eq!(vectors.len(), 27);
    let mut refused = 0;
    for v in &vectors {
        let out = post(v.kind, Some(v.dex));
        assert_eq!(
            dex_name_refused(&snapshot().perp_dexs, v.dex),
            !v.ok,
            "{} {}",
            v.kind,
            v.case
        );
        if v.ok {
            let main = post(v.kind, None);
            assert_eq!(main.status, 200, "{} main: {}", v.kind, main.body);
            assert_eq!(out, main, "{} {}", v.kind, v.case);
        } else {
            assert_eq!(
                out,
                InfoHttpResponse::service_error(),
                "{} {}",
                v.kind,
                v.case
            );
            refused += 1;
        }
    }
    assert_eq!(refused, 18);
    // The node's bound: 101 bytes are refused before the lookup.
    assert!(vectors.iter().any(|v| v.dex.len() == 101 && !v.ok));
}

/// Controls on the rule itself.
#[test]
fn dex_name_rule_controls() {
    let dexs = snapshot().perp_dexs;
    // The empty name is accepted even without a registered empty row.
    assert!(!dex_name_refused(&["abc".to_string()], ""));
    // An empty registry entry does not make a non-empty name known.
    assert!(dex_name_refused(&dexs, " "));
    // Exact bytes: no prefix, extension or case folding.
    for name in ["ab", "abcd", "ABC", "abc ", "xyz\u{0}"] {
        assert!(dex_name_refused(&dexs, name), "{name:?}");
    }
    // A registered name longer than the bound is still refused (`cmp $0x65; jb` at 0x297bb6e).
    assert!(OBSERVATIONS.contains("0x297bb6e 4983fc65 cmp r12, 0x65"));
    let long = "q".repeat(101);
    assert!(dex_name_refused(&[String::new(), long.clone()], &long));
    let edge = "q".repeat(100);
    assert!(!dex_name_refused(&[String::new(), edge.clone()], &edge));
    assert_eq!(MAX_DEX_NAME_LEN, 100);
}

/// Missing selects the main DEX. Null fails in the #115 string visitor before lookup.
#[test]
fn absent_null_and_mistyped_dex() {
    for kind in ["meta", "clearinghouseState", "subAccounts"] {
        let mut server = InfoApiServer::new(snapshot());
        let body = request(kind, None).replace('}', r#","dex":null}"#);
        let out = server.handle_post(IpAddr::V4(Ipv4Addr::LOCALHOST), body.as_bytes(), 0.001);
        assert_eq!(post(kind, None), post(kind, Some("")), "{kind} absent");
        assert_eq!(out.status, 422, "{kind} null");
        assert_eq!(out.body, "Failed to deserialize the JSON body into the target type");
        let body = request(kind, None).replace('}', r#","dex":7}"#);
        let out = server.handle_post(IpAddr::V4(Ipv4Addr::LOCALHOST), body.as_bytes(), 0.001);
        assert_eq!(out.status, 422, "{kind} mistyped");
    }
}
