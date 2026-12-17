use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;
use std::io::{self, BufRead};

fn main() {
    let mut srv = EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Mainnet),
        ExpensiveCallLimiter::new(2, 2, 5.0, 5.0),
    );
    for line in io::stdin().lock().lines() {
        let hex = line.unwrap();
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let input = String::from_utf8(bytes).unwrap();
        let (request, _body) = input.split_once('\n').unwrap();
        #[cfg(replies)]
        srv.backend.queue_forward_body(_body).unwrap();
        let (status, response) = srv.handle_http_body(request.as_bytes());
        assert_eq!(status, 200);
        println!("{response}");
    }
}
