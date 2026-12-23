//! RE-012-i11361-info-flags. These are parser and in-memory router calls.
//! No socket or file writer is involved.

use global_constants::ChainName;
use hl_node::info_request::{InfoRequest, Rejection, read};
use info_api::handler::{InfoApiServer, InfoStateSnapshot};
use info_api::router::{InfoHttpRouter, InfoRequestRateLimiter, request_weight};
use serde_json::{Value, json};

fn check(body: &str, accepted: bool) -> Option<InfoRequest> {
    let request = read(Some("application/json"), body.as_bytes());
    let peer = "192.0.2.10".parse().unwrap();
    let mut router = InfoHttpRouter::new(
        InfoApiServer::new(InfoStateSnapshot::new(ChainName::Mainnet, 0, 0)),
        InfoRequestRateLimiter::new(10_000, 60_000),
    );
    let reply = router.route("POST", "/info", peer, body.as_bytes(), 1_000, 0.0);
    let weight = router.rate_limiter.used_weight(peer, 1_000);
    if accepted {
        let request = request.unwrap();
        assert_eq!(reply.status, 200, "{body}");
        assert_eq!(weight, request_weight(request.kind()), "{body}");
        Some(request)
    } else {
        assert_eq!(request, Err(Rejection::Data), "{body}");
        assert_eq!(reply.status, 422, "{body}");
        assert_eq!(
            reply.body,
            "Failed to deserialize the JSON body into the target type"
        );
        assert_eq!(weight, 0);
        None
    }
}

#[test]
fn absent_flags_default_false_but_null_is_refused() {
    for (mut body, key) in [
        (json!({"type":"spotMeta"}), "includeDebugDetails"),
        (
            json!({"type":"spotClearinghouseState","user":format!("0x{}", "12".repeat(20))}),
            "ignorePortfolioMargin",
        ),
        (json!({"type":"settledOutcome","outcome":1}), "only_use_db"),
        (
            json!({"type":"settledQuestion","question":1}),
            "only_use_db",
        ),
    ] {
        let missing = check(&body.to_string(), true);
        body[key] = json!(false);
        assert_eq!(check(&body.to_string(), true), missing);
        body[key] = json!(true);
        assert_ne!(check(&body.to_string(), true), missing);
        for bad in [Value::Null, json!(1), json!("false")] {
            body[key] = bad;
            check(&body.to_string(), false);
        }
    }
}

fn l4() -> Value {
    json!({
        "type":"fileSnapshot", "outPath":"x", "includeHeightInOutput":true,
        "request":{"type":"l4Snapshots", "includeUsers":true, "includeTriggerOrders":false}
    })
}

#[test]
fn file_snapshot_checks_required_flags_before_the_peer_gate() {
    for key in [
        "includeHeightInOutput",
        "includeUsers",
        "includeTriggerOrders",
    ] {
        for value in [
            None,
            Some(Value::Null),
            Some(json!(1)),
            Some(json!(false)),
            Some(json!(true)),
        ] {
            let mut body = l4();
            let target = if key == "includeHeightInOutput" {
                &mut body
            } else {
                &mut body["request"]
            };
            let valid = matches!(value, Some(Value::Bool(_)));
            if let Some(value) = value {
                target[key] = value;
            } else {
                target.as_object_mut().unwrap().remove(key);
            }
            check(&body.to_string(), valid);
        }
    }
    check(
        r#"{"type":"fileSnapshot","request":{"type":"referrerStates"},"outPath":"x"}"#,
        false,
    );
}

#[test]
fn l4_details_default_false_and_coin_is_nullable() {
    let mut body = l4();
    let missing = check(&body.to_string(), true);
    body["request"]["includeL4Details"] = json!(false);
    assert_eq!(check(&body.to_string(), true), missing);
    body["request"]["includeL4Details"] = json!(true);
    assert_ne!(check(&body.to_string(), true), missing);
    for bad in [Value::Null, json!(1)] {
        body["request"]["includeL4Details"] = bad;
        check(&body.to_string(), false);
    }
    let mut body = l4();
    body["request"]["coin"] = Value::Null;
    assert_eq!(check(&body.to_string(), true), missing);
    body["request"]["coin"] = json!("BTC");
    assert_ne!(check(&body.to_string(), true), missing);
    body["request"]["coin"] = json!(false);
    check(&body.to_string(), false);
}

#[test]
fn repeated_l4_members_fail_even_when_the_first_value_is_null() {
    for duplicate in [
        r#""coin":null,"coin":null"#,
        r#""coin":"BTC","co\u0069n":null"#,
        r#""includeL4Details":true,"includeL4Details":false"#,
    ] {
        let body = format!(
            r#"{{"type":"fileSnapshot","outPath":"x","includeHeightInOutput":true,"request":{{"type":"l4Snapshots","includeUsers":true,"includeTriggerOrders":false,{duplicate}}}}}"#
        );
        check(&body, false);
    }
}
