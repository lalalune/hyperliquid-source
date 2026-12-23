//! RE-012-i11361-info-dex-defaults. Omission and JSON null take different
//! map paths in the nine #115 requests with a DEX name.

use global_constants::ChainName;
use hl_node::info_request::{InfoRequest, Rejection, read};
use info_api::handler::{InfoApiServer, InfoStateSnapshot};
use info_api::request::ALL_INFO_REQUEST_KINDS;
use info_api::router::{InfoHttpRouter, InfoRequestRateLimiter, request_weight};
use serde_json::{Value, json};

const DEFAULTED: [usize; 7] = [3, 7, 9, 11, 18, 31, 34];
const REQUIRED: [usize; 2] = [32, 38];

fn check(slot: usize, field: &str, dex: Option<Value>) -> Result<InfoRequest, Rejection> {
    let kind = ALL_INFO_REQUEST_KINDS[slot];
    let mut value = json!({"type": kind.as_wire_name()});
    if matches!(slot, 7 | 9 | 11 | 18) {
        value["user"] = json!(format!("0x{}", "12".repeat(20)));
    }
    if slot == 34 {
        value["id"] = json!(1);
    }
    if let Some(dex) = dex {
        value[field] = dex;
    }
    let body = serde_json::to_vec(&value).unwrap();
    let request = read(Some("application/json"), &body);
    let mut snapshot = InfoStateSnapshot::new(ChainName::Mainnet, 0, 0);
    snapshot.perp_dexs = vec![String::new(), "xyz".into()];
    let mut router = InfoHttpRouter::new(
        InfoApiServer::new(snapshot),
        InfoRequestRateLimiter::new(10_000, 60_000),
    );
    let peer = "192.0.2.14".parse().unwrap();
    let response = router.route("POST", "/info", peer, &body, 10, 0.0);
    let charge = router.rate_limiter.used_weight(peer, 10);
    if request.is_ok() {
        assert_ne!(response.status, 422, "{value}");
        assert_eq!(charge, request_weight(kind), "{value}");
    } else {
        assert_eq!(response.status, 422, "{value}");
        assert_eq!(
            response.body,
            "Failed to deserialize the JSON body into the target type"
        );
        assert_eq!(charge, 0, "{value}");
    }
    request
}

#[test]
fn omitting_dex_defaults_only_seven_request_types() {
    for slot in DEFAULTED.into_iter().chain(REQUIRED) {
        let empty = check(slot, "dex", Some(json!(""))).unwrap();
        let named = check(slot, "dex", Some(json!("xyz"))).unwrap();
        assert_ne!(named, empty);
        let expected = if REQUIRED.contains(&slot) {
            Err(Rejection::Data)
        } else {
            Ok(empty)
        };
        assert_eq!(check(slot, "dex", None), expected);
        assert_eq!(check(slot, "Dex", Some(Value::Null)), expected);
    }
}

#[test]
fn null_dex_never_selects_the_main_dex() {
    for slot in DEFAULTED.into_iter().chain(REQUIRED) {
        for value in [Value::Null, json!(false)] {
            assert_eq!(check(slot, "dex", Some(value)), Err(Rejection::Data));
        }
    }
}
