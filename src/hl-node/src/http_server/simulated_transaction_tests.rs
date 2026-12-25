//! `eth_call` against node #115 in `RE-012-i11361-simulated-transaction`: the transaction that a
//! request becomes, or its refusal. The code of the callee returns its gas, the price and the
//! number of data bytes.

use serde_json::{Value, json};

use super::*;

const VECTORS: &str =
    include_str!("../../../../research/work-items/RE-012-i11361-simulated-transaction/vectors.json");

/// Gas that a call without an access list pays before its code runs.
fn intrinsic(request: &Value) -> u64 {
    let data = ["input", "data"].iter().find_map(|name| request[name].as_str()).unwrap_or("0x");
    let nonzero = data.as_bytes()[2..].chunks(2).filter(|byte| *byte != b"00").count() as u64;
    21_000 + 16 * nonzero
}

#[test]
fn a_request_becomes_the_transaction_of_node115_or_is_refused() {
    let vectors: Vec<(String, Value)> = serde_json::from_str(VECTORS).unwrap();
    let dir = std::env::temp_dir().join(format!("hl-simulated-transaction-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let engine = NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap();
    let config = HttpServerConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        serve_info: false,
        serve_evm_rpc: true,
    };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(engine)), config).unwrap();
    let (mut wrong, mut ran) = (Vec::new(), 0);
    for (params, expected) in &vectors {
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"eth_call","params":{params}}}"#);
        let reply = http_post(server.local_addr(), "/evm", &body).unwrap().body;
        let reply: Value = serde_json::from_str(&reply).unwrap();
        let same = if expected.get("code").is_some() {
            reply["error"] == *expected
        } else if expected["type"] == 3 {
            // `src/evm` cannot run a blob transaction.
            reply["error"]["message"] == "eth_call requires EVM state that is not loaded"
        } else {
            ran += 1;
            let request = &serde_json::from_str::<Value>(params).unwrap()[0];
            let Some(left) = expected["gasLimit"].as_u64().unwrap().checked_sub(intrinsic(request)) else {
                // The balance pays for no gas. The text is in `RE-012-i11361-simulation-errors`.
                if reply["error"] != json!({"code": -32000, "message": "intrinsic gas too low"}) {
                    wrong.push(format!("{body}\n  hl-node {reply}"));
                }
                continue;
            };
            let words = [
                u128::from(left - 2),
                expected["gasPrice"].as_str().unwrap().parse().unwrap(),
                u128::from(expected["data"].as_u64().unwrap()),
            ];
            let output: String = words.iter().map(|word| format!("{word:064x}")).collect();
            // A creation runs the zeros of its data and leaves no code.
            reply["result"] == if request["to"].is_null() { "0x".into() } else { format!("0x{output}") }
        };
        if !same {
            wrong.push(format!("{body}\n  #115    {expected}\n  hl-node {reply}"));
        }
    }
    server.stop();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(wrong.is_empty(), "{} of {}:\n{}", wrong.len(), vectors.len(), wrong.join("\n"));
    assert_eq!((vectors.len(), ran), (239, 137));
}
