//! #115: pool replacement at 0x175d250 and retained eth_call owner at 0x2b21812.
use evm_rpc::permit_pools::{ConfigTracker, PermitPool, PermitPools, PoolConfig};
use evm_rpc::{ExpensiveCallLimiter, LimiterSelector::CallOrEstimateGas as Calls, PermitOutcome};
use std::sync::{Arc, LazyLock, Mutex};

// Each selection models a successful reload. The call limit goes 1 -> 2 -> 1 -> 1.
struct Schedule {
    config: [PoolConfig; 2],
    step: usize,
}

impl ConfigTracker for Schedule {
    fn root() -> &'static String {
        static ROOT: LazyLock<String> = LazyLock::new(String::new);
        &ROOT
    }

    fn open(_: (String, bool)) -> Self {
        Self {
            config: [PoolConfig {
                count: 1,
                timeout: 1.0,
            }; 2],
            step: 0,
        }
    }

    fn reload(&mut self) -> bool {
        self.step += 1;
        self.config[0].count = if self.step == 2 { 2 } else { 1 };
        true
    }

    fn config(&self) -> &[PoolConfig; 2] {
        &self.config
    }
}

// Exercise the existing synchronous counter only on the selected owner's call lane.
struct Pool(Mutex<ExpensiveCallLimiter>);
impl PermitPool for Pool {
    fn new(n: usize) -> Self {
        Self(Mutex::new(ExpensiveCallLimiter::new(n, 0, 1.0, 0.0)))
    }
}

#[test]
fn late_release_targets_the_acquired_pool_even_when_its_limit_returns() {
    use PermitOutcome::{Acquired, Pending};
    let mut pools = PermitPools::<Schedule, Pool>::construct(|p| p);
    let first = pools.select(Calls).0;
    assert_eq!(first.0.lock().unwrap().try_acquire(Calls), Acquired);
    let middle = pools.select(Calls).0;
    middle.0.lock().unwrap().close(Calls);
    let current = pools.select(Calls).0;
    assert_eq!(current.0.lock().unwrap().try_acquire(Calls), Acquired);

    // Completion uses the saved owner, even though both limits are now one.
    first.0.lock().unwrap().release(Calls);
    let unchanged = pools.select(Calls).0;
    assert!(Arc::ptr_eq(&current, &unchanged));
    assert_eq!(unchanged.0.lock().unwrap().try_acquire(Calls), Pending);
    assert_eq!(first.0.lock().unwrap().try_acquire(Calls), Acquired);
    current.0.lock().unwrap().release(Calls);
    assert_eq!(unchanged.0.lock().unwrap().try_acquire(Calls), Acquired);
}
