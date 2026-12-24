//! The requests that node #115 runs or refuses. The expected outcomes are those
//! of the target's own router code (research/work-items/RE-011-node115-request-admission).

use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

const VECTORS: &str = include_str!("../../../research/work-items/RE-011-node115-request-admission/vectors.tsv");

fn server() -> EvmRpcServer {
    let backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0))
}

fn error(code: i32, message: &str, id: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":{code},"message":"{message}"}}}}"#)
}

#[test]
fn requests_are_refused_as_in_the_target() {
    let mut server = server();
    let (mut accepted, mut refused) = (0, 0);
    for row in VECTORS.lines().skip(1) {
        let [case, text, outcome, message, id] = row.split('\t').collect::<Vec<_>>().try_into().unwrap();
        if case.starts_with("array of") || case == "batch of 21" {
            continue; // Not JSON objects. The last one is below.
        }
        let mut answer = |body: &str| {
            let (status, reply) = server.handle_http_body(body.as_bytes());
            assert_eq!(status, 200, "{case}");
            reply
        };
        let reply = answer(text);
        match outcome {
            "accepted" => {
                accepted += 1;
                assert!(!reply.contains("-32600") && !reply.contains("-32700"), "{case}: {reply}");
            }
            "InvalidRequest" => {
                refused += 1;
                assert_eq!(reply, error(-32600, message, id), "{case}");
            }
            "Parse" => {
                assert_eq!(reply, error(-32700, message, id), "{case}");
                continue; // In a batch it spoils the whole text.
            }
            other => panic!("{other}"),
        }
        // Each element of a batch has the same reply, and none is left out.
        assert_eq!(answer(&format!("[{text},{text}]")), format!("[{reply},{reply}]"), "{case}");
    }
    assert_eq!((accepted, refused), (9, 25));
}

#[test]
fn a_batch_has_1_to_20_requests() {
    let mut server = server();
    let mut batch = |len| {
        let request = r#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId"}"#;
        server.handle_http_body(format!("[{}]", vec![request; len].join(",")).as_bytes()).1
    };
    let row = VECTORS.lines().last().unwrap().split('\t').collect::<Vec<_>>();
    let ["batch of 21", "", code, message, data] = row[..] else { panic!("{row:?}") };
    let expected = format!(r#"{{"jsonrpc":"2.0","id":null,"error":{{"code":{code},"message":"{message}","data":"{data}"}}}}"#);
    assert_eq!(batch(0), error(-32600, "Invalid request", "null"));
    assert_eq!(batch(20).matches(r#""result":"0x3e7""#).count(), 20);
    assert_eq!(batch(21), expected);
}
