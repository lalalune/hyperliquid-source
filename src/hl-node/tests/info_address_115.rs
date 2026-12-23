//! The 28 map fields that reach 0x21224d0 in RE-012-i11361-info-address.
//! The optional path at 0x200a240 handles only slots 1 and 14.

use global_constants::ChainName;
use hl_node::info_request::{InfoRequest, Rejection, read};
use info_api::handler::{InfoApiServer, InfoStateSnapshot};
use info_api::request::ALL_INFO_REQUEST_KINDS;
use info_api::router::{InfoHttpRouter, InfoRequestRateLimiter, request_weight};
use serde_json::{Value, json};

const ADDRESS: &str = "0xAbCd000000000000000000000000000000000000";
const OTHER: &str = "0x5555555555555555555555555555555555555555";
const REFUSAL: &str = "Failed to deserialize the JSON body into the target type";

fn fields() -> Vec<(&'static str, &'static str)> {
    let slots = [
        1, 2, 7, 8, 9, 11, 12, 14, 15, 16, 17, 18, 19, 20, 21, 22, 25, 26, 27, 28, 29, 30, 37, 39,
        42, 50, 54,
    ];
    let mut fields = Vec::new();
    for slot in slots {
        let name = ALL_INFO_REQUEST_KINDS[slot].as_wire_name();
        fields.push((name, if slot == 14 { "leader" } else { "user" }));
        if slot == 28 {
            fields.push((name, "builder"));
        }
    }
    fields
}

fn body(name: &str, key: &str, value: Option<Value>) -> Vec<u8> {
    let mut request = json!({"type": name});
    if name == "maxBuilderFee" {
        request[if key == "builder" { "user" } else { "builder" }] = json!(OTHER);
    }
    if name == "activeAssetData" {
        request["coin"] = json!("BTC");
    }
    if let Some(input) = value {
        request[key] = input;
    }
    serde_json::to_vec(&request).unwrap()
}

fn decode(body: &[u8]) -> Result<InfoRequest, Rejection> {
    read(Some("application/json"), body)
}

fn route(body: &[u8]) -> (u16, String, u64) {
    let mut snapshot = InfoStateSnapshot::new(ChainName::Mainnet, 0, 0);
    let mut address = [0; 20];
    address[..2].copy_from_slice(&[0xab, 0xcd]);
    snapshot.max_builder_fees.insert((address, [0x55; 20]), 73);
    snapshot.max_builder_fees.insert(([0x55; 20], address), 91);
    let peer = "192.0.2.20".parse().unwrap();
    let mut router = InfoHttpRouter::new(
        InfoApiServer::new(snapshot),
        InfoRequestRateLimiter::new(10_000, 60_000),
    );
    let reply = router.route("POST", "/info", peer, body, 1_000, 0.0);
    (
        reply.status,
        reply.body,
        router.rate_limiter.used_weight(peer, 1_000),
    )
}

fn refused(body: &[u8]) {
    let context = String::from_utf8_lossy(body);
    assert_eq!(decode(body), Err(Rejection::Data), "{context}");
    assert_eq!(route(body), (422, REFUSAL.into(), 0), "{context}");
}

#[test]
fn address_spellings_select_the_same_account_for_every_field() {
    let spaced = format!("0xA\tB\nC\rD E{}", " ".repeat(31));
    for (name, key) in fields() {
        let canonical = body(name, key, Some(json!(ADDRESS)));
        let expected = decode(&canonical).unwrap();
        let response = route(&canonical);
        assert_eq!(response.2, request_weight(expected.kind()), "{name}.{key}");
        if name == "maxBuilderFee" {
            assert_eq!(response.1, if key == "user" { "73" } else { "91" });
        }
        for text in [&ADDRESS[2..], spaced.as_str()] {
            let alternate = body(name, key, Some(json!(text)));
            assert_eq!(
                decode(&alternate).as_ref(),
                Ok(&expected),
                "{name}.{key} {text:?}"
            );
            assert_eq!(route(&alternate), response, "{name}.{key} {text:?}");
        }
    }
}

#[test]
fn absent_and_null_preserve_the_two_optional_fields() {
    for (name, key) in fields() {
        let missing = body(name, key, None);
        let null = body(name, key, Some(Value::Null));
        if matches!(name, "webData2" | "vaultSummaries") {
            let request = decode(&missing).unwrap();
            assert_eq!(decode(&null), Ok(request.clone()));
            assert_eq!(route(&missing).2, request_weight(request.kind()));
            assert_eq!(route(&missing), route(&null));
        } else {
            refused(&missing);
            refused(&null);
        }
    }
}

#[test]
fn bad_values_are_rejected_before_charging_any_variant() {
    for (name, key) in fields() {
        for bad in [
            json!(false),
            json!(ADDRESS.replace("0x", "0X")),
            json!(format!("0{}", &ADDRESS[2..])),
            json!(format!("G{}", &ADDRESS[3..])),
        ] {
            refused(&body(name, key, Some(bad)));
        }
    }
}
