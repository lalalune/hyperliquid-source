use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;
use std::io::BufRead;

fn main() {
    let mut server = EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Mainnet),
        ExpensiveCallLimiter::new(2, 2, 5.0, 5.0),
    );
    for line in std::io::stdin().lock().lines() {
        let (status, response) = server.handle_http_body(line.unwrap().as_bytes());
        assert_eq!(status, 200);
        assert!(server.backend.forwarded_raw_txs.is_empty());
        println!("{response}");
    }
}
