use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;
use std::io::Read;

fn main() {
    let mut server = EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Mainnet),
        ExpensiveCallLimiter::new(2, 2, 5.0, 5.0),
    );
    let mut requests = String::new();
    std::io::stdin().read_to_string(&mut requests).unwrap();
    for line in requests.split_terminator('\0') {
        let (status, response) = server.handle_http_body(line.as_bytes());
        assert_eq!(status, 200);
        assert!(server.backend.forwarded_raw_txs.is_empty());
        println!("{response}");
    }
}
