//! What a `POST /info` must contain. The fields and replies are those found in
//! the #115 deserializer and its rejection path, not output of this code.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, RwLock};

use global_constants::ChainName;
use hl_node::engine::NodeEngine;
use hl_node::http_server::{HttpServerConfig, LocalHttpServer};
use hl_node::info_request::{FileSnapshot, InfoRequest, Rejection, User, read};
use info_api::request::InfoRequestKind;

const JSON: Option<&str> = Some("application/json");
const USER: &str = r#""user":"0x0707070707070707070707070707070707070707""#;

/// Type, required members, and members that may be absent.
const REQUESTS: [(&str, &[&str], &[&str]); 55] = [
    (
        "fileSnapshot",
        &[r#""request":{"type":"referrerStates"}"#, r#""outPath":"a""#, r#""includeHeightInOutput":true"#],
        &[],
    ),
    ("webData2", &[], &[USER]),
    ("webData3", &[USER], &[]),
    ("meta", &[], &[r#""dex":"a""#]),
    ("spotMeta", &[], &[r#""includeDebugDetails":true"#]),
    ("outcomeMeta", &[], &[]),
    ("outcomeDeployerLimits", &[r#""venue":"a""#], &[]),
    ("clearinghouseState", &[USER], &[r#""dex":"a""#]),
    ("spotClearinghouseState", &[USER], &[r#""ignorePortfolioMargin":true"#]),
    ("openOrders", &[USER], &[r#""dex":"a""#]),
    ("exchangeStatus", &[], &[]),
    ("frontendOpenOrders", &[USER], &[r#""dex":"a""#]),
    ("activeAssetData", &[USER, r#""coin":"a""#], &[]),
    ("maxMarketOrderNtls", &[], &[]),
    ("vaultSummaries", &[], &[r#""leader":null"#]),
    ("userVaultEquities", &[USER], &[]),
    ("leadingVaults", &[USER], &[]),
    ("extraAgents", &[USER], &[]),
    ("subAccounts", &[USER], &[r#""dex":"a""#]),
    ("subAccounts2", &[USER], &[]),
    ("userFees", &[USER], &[]),
    ("userRateLimit", &[USER], &[]),
    ("spotDeployState", &[USER], &[]),
    ("spotPairDeployAuctionStatus", &[], &[]),
    ("perpDeployAuctionStatus", &[], &[]),
    ("votes", &[USER], &[]),
    ("delegations", &[USER], &[]),
    ("delegatorSummary", &[USER], &[]),
    ("maxBuilderFee", &[USER, r#""builder":"0x0808080808080808080808080808080808080808""#], &[]),
    ("userToMultiSigSigners", &[USER], &[]),
    ("userRole", &[USER], &[]),
    ("perpsAtOpenInterestCap", &[], &[r#""dex":"a""#]),
    ("perpDexLimits", &[r#""dex":"a""#], &[]),
    ("validatorL1Votes", &[], &[]),
    ("marginTable", &[r#""id":1"#], &[r#""dex":"a""#]),
    ("perpDexs", &[], &[]),
    ("allPerpMetas", &[], &[]),
    ("userDexAbstraction", &[USER], &[]),
    ("perpDexStatus", &[r#""dex":"a""#], &[]),
    ("borrowLendUserState", &[USER], &[]),
    ("borrowLendReserveState", &[r#""token":1"#], &[]),
    ("allBorrowLendReserveStates", &[], &[]),
    ("userAbstraction", &[USER], &[]),
    ("perpAnnotation", &[r#""coin":"a""#], &[]),
    ("perpCategories", &[], &[]),
    ("perpConciseAnnotations", &[], &[]),
    ("tokenAnnotation", &[r#""token":1"#], &[]),
    ("tokenConciseAnnotations", &[], &[]),
    ("settledOutcome", &[r#""outcome":1"#], &[r#""only_use_db":true"#]),
    ("settledQuestion", &[r#""question":1"#], &[r#""only_use_db":true"#]),
    ("approvedBuilders", &[USER], &[]),
    ("gossipPriorityAuctionStatus", &[], &[]),
    ("outcomeTemplates", &[], &[]),
    ("aqav2InterestHistory", &[r#""token":1"#], &[]),
    ("userStarState", &[USER], &[]),
];

fn body(name: &str, members: &[&str]) -> String {
    let mut all = vec![format!(r#""type":"{name}""#)];
    all.extend(members.iter().map(|m| m.to_string()));
    format!("{{{}}}", all.join(","))
}

#[test]
fn each_type_needs_the_members_that_node_115_needs() {
    for (index, (name, required, optional)) in REQUESTS.iter().enumerate() {
        let kind = InfoRequestKind::from_wire_name(name).unwrap();
        assert_eq!(kind as usize, index);
        let accepts = |members: &[&str]| {
            let body = body(name, members);
            assert_eq!(read(JSON, body.as_bytes()).map(|r| r.kind()), Ok(kind), "{body}");
        };
        let refuses = |members: &[&str]| {
            let body = body(name, members);
            assert_eq!(read(JSON, body.as_bytes()), Err(Rejection::Data), "{body}");
        };
        accepts(required);
        accepts(&[*required, *optional].concat());
        for missing in 0..required.len() {
            let mut members = required.to_vec();
            members.remove(missing);
            refuses(&members);
        }
        for member in [*required, *optional].concat() {
            refuses(&[*required, *optional, &[member]].concat());
            let key = member.split_once(':').unwrap().0;
            let wrong = format!("{key}:[]");
            let others = [*required, *optional].concat();
            let others = others.into_iter().filter(|m| *m != member);
            refuses(&others.chain([wrong.as_str()]).collect::<Vec<_>>());
        }
    }
}

#[test]
fn the_members_of_a_snapshot_request_are_read_too() {
    let ask = |inner: &str| {
        let request = format!(r#""request":{{"type":{inner}}}"#);
        let body = body("fileSnapshot", &[&request, r#""outPath":"a""#, r#""includeHeightInOutput":false"#]);
        read(JSON, body.as_bytes())
    };
    let full = r#""l4Snapshots","includeUsers":true,"includeTriggerOrders":false,"coin":"BTC","includeL4Details":true"#;
    let Ok(InfoRequest::FileSnapshot { request, .. }) = ask(full) else { panic!("not read") };
    assert_eq!(
        request,
        FileSnapshot::L4Snapshots {
            include_users: true,
            include_trigger_orders: false,
            coin: Some("BTC".into()),
            include_l4_details: true,
        }
    );
    assert!(ask(r#""l4Snapshots","includeUsers":true,"includeTriggerOrders":false"#).is_ok());
    assert_eq!(ask(r#""l4Snapshots","includeUsers":true"#), Err(Rejection::Data));
    assert_eq!(ask(r#""l4Snapshots","includeTriggerOrders":true"#), Err(Rejection::Data));
    assert_eq!(ask(r#""other""#), Err(Rejection::Data));
}

fn snapshot_input(request: &str) -> Result<FileSnapshot, Rejection> {
    let json = format!(
        r#"{{"type":"fileSnapshot","request":{request},"outPath":"p","includeHeightInOutput":true}}"#
    );
    let InfoRequest::FileSnapshot { request, .. } = read(Some("application/json"), json.as_bytes())? else {
        panic!("unexpected Info request")
    };
    Ok(request)
}

#[test]
fn snapshot_sequence_defaults() {
    for (request, coin, details) in [
        (r#"["l4Snapshots",true,false]"#, None, false),
        (r#"["l4Snapshots",true,false,null]"#, None, false),
        (r#"["l4Snapshots",true,false,"BTC"]"#, Some("BTC"), false),
        (r#"["l4Snapshots",true,false,null,true]"#, None, true),
        (r#"["l4Snapshots",true,false,"BTC",true]"#, Some("BTC"), true),
    ] {
        let result = snapshot_input(request);
        println!("{request} => {result:?}");
        assert_eq!(
            result,
            Ok(FileSnapshot::L4Snapshots {
                include_users: true,
                include_trigger_orders: false,
                coin: coin.map(String::from),
                include_l4_details: details,
            })
        );
    }
}

#[test]
fn snapshot_map_defaults() {
    for (extra, coin, details) in [
        ("", None, false),
        (r#","coin":null"#, None, false),
        (r#","coin":"BTC""#, Some("BTC"), false),
        (r#","includeL4Details":true"#, None, true),
        (r#","coin":"BTC","includeL4Details":true"#, Some("BTC"), true),
    ] {
        let request = format!(
            r#"{{"type":"l4Snapshots","includeUsers":true,"includeTriggerOrders":false{extra}}}"#
        );
        let result = snapshot_input(&request);
        println!("{request} => {result:?}");
        assert_eq!(
            result,
            Ok(FileSnapshot::L4Snapshots {
                include_users: true,
                include_trigger_orders: false,
                coin: coin.map(String::from),
                include_l4_details: details,
            })
        );
    }
}

#[test]
fn snapshot_sequence_lengths() {
    for (body, consumed) in [(r#"["l4Snapshots"]"#, 0), (r#"["l4Snapshots",true]"#, 1)] {
        let err = serde_json::from_str::<FileSnapshot>(body).unwrap_err();
        println!("{body} => {err}");
        let expected = format!(
            "invalid length {consumed}, expected struct variant FileSnapshotRequest::L4Snapshots with 4 elements"
        );
        assert_eq!(err.to_string(), expected);
    }
    let excess = r#"["l4Snapshots",true,false,null,true,false]"#;
    let err = serde_json::from_str::<FileSnapshot>(excess).unwrap_err();
    println!("{excess} => {err}");
    assert_eq!(err.to_string(), "invalid length 5, expected 4 elements in sequence");
}

#[test]
fn snapshot_rejected_inputs() {
    for request in [
        r#"{}"#,
        r#"{"includeUsers":true,"includeTriggerOrders":false}"#,
        r#"{"type":"l4Snapshots","includeTriggerOrders":false}"#,
        r#"{"type":"l4Snapshots","includeUsers":true}"#,
        r#"{"type":"l4Snapshots","includeUsers":true,"includeUsers":false,"includeTriggerOrders":false}"#,
        r#"{"type":"l4Snapshots","includeUsers":true,"includeTriggerOrders":false,"coin":42}"#,
        r#"{"type":"l4Snapshots","includeUsers":true,"includeTriggerOrders":false,"includeL4Details":null}"#,
        r#"["unknown",true,false]"#,
        r#"["l4Snapshots"]"#,
        r#"["l4Snapshots",true]"#,
        r#"["l4Snapshots",null,false]"#,
        r#"["l4Snapshots",true,"no"]"#,
        r#"["l4Snapshots",true,false,true]"#,
        r#"["l4Snapshots",true,false,42]"#,
        r#"["l4Snapshots",true,false,null,null]"#,
        r#"["l4Snapshots",true,false,null,true,false]"#,
    ] {
        assert_eq!(snapshot_input(request), Err(Rejection::Data), "{request}");
    }
}

#[test]
fn a_refused_body_is_data_or_syntax() {
    for (body, expected) in [
        ("", Rejection::Syntax),
        ("{", Rejection::Syntax),
        (r#"{"type":"meta""#, Rejection::Syntax),
        (r#"{"type":"meta",}"#, Rejection::Syntax),
        ("nonsense", Rejection::Syntax),
        ("{}", Rejection::Data),
        ("5", Rejection::Data),
        ("null", Rejection::Data),
        (r#"{"type":"Meta"}"#, Rejection::Data),
        (r#"{"type":3}"#, Rejection::Data),
        (r#"{"type":"meta","type":"meta"}"#, Rejection::Data),
        (r#"{"type":"userFees","user":"0x07"}"#, Rejection::Data),
        (r#"{"type":"userFees","user":null}"#, Rejection::Data),
    ] {
        assert_eq!(read(JSON, body.as_bytes()), Err(expected), "{body}");
    }
    // Unknown members, the order of members, and text after the value do not matter.
    for body in [
        r#"{"a":[1,{"b":null}],"type":"meta"}"#,
        "{\"dex\":\"\",\"type\":\"meta\"}\n",
        r#"{"type":"meta"} }{"#,
    ] {
        assert_eq!(read(JSON, body.as_bytes()), Ok(InfoRequest::Meta { dex: String::new() }));
    }
    assert_eq!(read(JSON, br#"{"type":"webData2"}"#), Ok(InfoRequest::WebData2 { user: None }));
    assert_eq!(
        read(JSON, format!(r#"{{{USER},"type":"votes"}}"#).as_bytes()),
        Ok(InfoRequest::Votes { user: User([7; 20]) })
    );
}

#[test]
fn a_refused_request_gets_the_status_and_text_of_node_115() {
    let dir = std::env::temp_dir().join(format!("hl-info-request-{}", std::process::id()));
    let engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let config = HttpServerConfig {
        bind_addr: ([127, 0, 0, 1], 0).into(),
        serve_info: true,
        serve_evm_rpc: false,
    };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(engine)), config).unwrap();
    let send = |content_type: &str, body: &str| {
        let mut stream = TcpStream::connect(server.local_addr()).unwrap();
        let length = body.len();
        write!(stream, "POST /info HTTP/1.1\r\n{content_type}Content-Length: {length}\r\n\r\n{body}").unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).unwrap();
        reply
    };
    let refused = |status: &str, text: &str| {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    };
    let data = refused(
        "422 Unprocessable Entity",
        "Failed to deserialize the JSON body into the target type",
    );
    let syntax = refused("400 Bad Request", "Failed to parse the request body as JSON");
    let content_type = refused(
        "415 Unsupported Media Type",
        "Expected request with `Content-Type: application/json`",
    );
    let json = "Content-Type: application/json\r\n";
    assert_eq!(send(json, r#"{"type":"openOrders"}"#), data);
    assert_eq!(send(json, r#"{"type":"notARealVariant"}"#), data);
    assert_eq!(send(json, r#"{"type":"openOrders""#), syntax);
    // The type is checked first, so the body does not matter.
    for header in ["", "Content-Type: text/plain\r\n", "Content-Type: application/jsonp\r\n", "Content-Type: json\r\n"] {
        assert_eq!(send(header, r#"{"type":"exchangeStatus"}"#), content_type, "{header}");
        assert_eq!(send(header, "{"), content_type, "{header}");
    }
    for header in [
        json,
        "content-type: Application/JSON; charset=utf-8\r\n",
        "Content-Type: application/vnd.api+json\r\n",
    ] {
        let reply = send(header, r#"{"type":"maxMarketOrderNtls"}"#);
        assert!(reply.starts_with("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"), "{reply}");
    }
    server.stop();
    let _ = std::fs::remove_dir_all(&dir);
}
