//! Whole `eth_call` transactions against the executor of node #115 in `RE-012-i11361-simulation-run`:
//! blob hashes, the blob fee, what the sender has to own, and the refusals.

use serde_json::Value;

use super::*;

const VECTORS: &str = include_str!("../../../../research/work-items/RE-012-i11361-simulation-run/vectors.json");

#[test]
fn blob_transactions_end_as_in_node115() {
    let vectors: Vec<(String, Value)> = serde_json::from_str(VECTORS).unwrap();
    let dir = std::env::temp_dir().join(format!("hl-simulation-run-{}", std::process::id()));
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
        let same = if expected["end"] == "success" {
            ran += 1;
            reply["result"] == expected["output"]
        } else {
            reply["error"] == *expected
        };
        if !same {
            wrong.push(format!("{body}\n  #115    {expected}\n  hl-node {reply}"));
        }
    }
    server.stop();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(wrong.is_empty(), "{} of {}:\n{}", wrong.len(), vectors.len(), wrong.join("\n"));
    assert_eq!((vectors.len(), ran), (128, 46));
}
