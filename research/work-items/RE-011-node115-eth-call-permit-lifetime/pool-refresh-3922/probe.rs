use evm_rpc::LimiterSelector::{CallOrEstimateGas, FilterLogs};
use evm_rpc::PermitOutcome::{Acquired, Pending, RejectedOrTimedOut};
use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn main() {
    let mut differences = 0;
    let mut checked = 0;
    for (selector, method) in [(CallOrEstimateGas, "eth_call"), (FilterLogs, "eth_getLogs")] {
        for condition in [Acquired, Pending, RejectedOrTimedOut] {
            for count in [2, 1] {
                let mut limiter = ExpensiveCallLimiter::new(2, 2, 2.5, 1.);
                if condition == Pending {
                    for _ in 0..2 {
                        assert_eq!(limiter.try_acquire(selector), Acquired);
                    }
                } else if condition == RejectedOrTimedOut {
                    limiter.close(selector);
                }
                assert_eq!(limiter.clone().try_acquire(selector), condition);
                let mut limits = [2, 2];
                limits[selector as usize] = count;
                let changed = limiter.refresh_limits(limits[0], limits[1]);
                assert_eq!(changed[selector as usize], count != 2);
                assert!(!changed[1 - selector as usize]);
                let expected = if count == 1 { Acquired } else { condition };
                let got = limiter.clone().try_acquire(selector);
                let mut server =
                    EvmRpcServer::new(InMemoryEvmRpcBackend::new(ChainName::Mainnet), limiter);
                let request =
                    format!(r#"{{"jsonrpc":"2.0","method":"{method}","id":7,"params":[{{}}]}}"#);
                let reply = server.handle_http_body(request.as_bytes()).1;
                assert_eq!(reply.contains(r#""result":"#), got == Acquired);
                if count == 2 || condition == Acquired {
                    assert_eq!(got, expected);
                }
                checked += 1;
                differences += usize::from(got != expected);
                println!("{method} 2->{count} before={condition:?} expected={expected:?} got={got:?} reply={reply}");
            }
        }
    }
    println!("{differences} differences in {checked} local checks");
}
