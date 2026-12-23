//! #115 dispatch slots 1 and 2 have different address visitors.
//! See RE-012-i11361-web-data-user for the native map and null paths.

use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot};
use info_api::router::{InfoHttpRouter, InfoRequestRateLimiter};

fn check(body: &str, status: u16, charge: u64) {
    let peer = "192.0.2.1".parse().unwrap();
    let server = InfoApiServer::new(InfoStateSnapshot::new(ChainName::Mainnet, 0, 0));
    let mut router = InfoHttpRouter::new(server, InfoRequestRateLimiter::new(60, 60_000));
    let direct = router.server.handle_post(peer, body.as_bytes(), 0.0);
    let routed = router.route("POST", "/info", peer, body.as_bytes(), 1000, 0.0);
    assert_eq!(direct.status, status, "{body}");
    assert_eq!(routed.status, status, "{body}");
    assert_eq!(routed.body, direct.body, "{body}");
    if status == 422 {
        assert_eq!(
            routed.body,
            "Failed to deserialize the JSON body into the target type"
        );
    } else {
        // The local snapshot still cannot serve a decoded WebData request.
        assert!(routed.body.contains("requires state that is not loaded"));
    }
    assert_eq!(
        router.rate_limiter.used_weight(peer, 1000),
        charge,
        "{body}"
    );
    assert_eq!(router.server.active_snapshot_readers(), 0);
}

#[test]
fn web_data_2_accepts_an_absent_user() {
    check(r#"{"type":"webData2"}"#, 500, 20);
    check(r#"{"type":"webData2","other":{"user":123}}"#, 500, 20);
}

#[test]
fn web_data_2_accepts_null() {
    check(r#"{"type":"webData2","user":null}"#, 500, 20);
    check(r#"{"user": null , "type":"webData2"}"#, 500, 20);
}

#[test]
fn web_data_3_still_requires_a_user() {
    check(r#"{"type":"webData3"}"#, 422, 0);
    check(r#"{"type":"webData3","user":null}"#, 422, 0);
}

#[test]
fn both_decode_an_address_and_refuse_bad_values_before_charging() {
    for (name, weight) in [("webData2", 20), ("webData3", 60)] {
        for invalid in ["false", "123", "[]", "{}", r#""null""#, r#""0x1234""#] {
            let body = format!(r#"{{"type":"{name}","user":{invalid}}}"#);
            check(&body, 422, 0);
        }
        let body = format!(r#"{{"type":"{name}","user":"0x{}"}}"#, "11".repeat(20));
        check(&body, 500, weight);
    }
}
