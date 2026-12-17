use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;
use std::io::BufRead;

fn main() {
    let mut server = EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Testnet),
        ExpensiveCallLimiter::new(2, 2, 5.0, 5.0),
    );
    for line in std::io::stdin().lock().lines() {
        let (_, response) = server.handle_http_body(line.unwrap().as_bytes());
        match server.backend.forwarded_raw_txs.pop() {
            Some(bytes) if response.contains("-32000") => println!("{bytes:?}"),
            None if response.contains("-32602") => println!("reject"),
            _ => println!("unexpected {response}"),
        }
    }
}
