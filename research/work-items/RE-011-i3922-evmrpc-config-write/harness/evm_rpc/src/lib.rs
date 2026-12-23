//! Stand-in for the evm_rpc crate of the node: EvmRpcConfig and its tracker (evm_rpc/src/expensive_call_limiter.rs).
pub mod expensive_call_limiter {
    use base::{file_mod_time_tracker::TrackedPath, FileModTimeTracker};
    use serde::{Deserialize, Serialize};
    /// Round 7: the node visitor is "struct EvmRpcConfig" (0x480dfc) with the four field names at 0x480e73, in this
    /// order. 0x16e5710 builds the default 16, 0.15, 16, 5.0 in that order; the time limits are f64 (0x3fc3333333333333).
    #[derive(Deserialize, Serialize)]
    pub struct EvmRpcConfig {
        pub max_concurrent_expensive_calls: usize,
        pub expensive_call_time_limit: f64,
        pub max_concurrent_get_logs_calls: usize,
        pub get_logs_time_limit: f64,
    }

    /// The caller 0x175ceb0 (evm_rpc/src/expensive_call_limiter.rs:46:98) passes the path record with create = false
    /// and no capture.
    #[inline(never)]
    pub fn evm_rpc_config(file: TrackedPath) -> FileModTimeTracker<EvmRpcConfig> {
        FileModTimeTracker::load_or_default(file, || EvmRpcConfig {
            max_concurrent_expensive_calls: 16, expensive_call_time_limit: 0.15,
            max_concurrent_get_logs_calls: 16, get_logs_time_limit: 5.0 })
    }

    #[inline(never)]
    pub fn reload(t: &mut FileModTimeTracker<EvmRpcConfig>) -> bool {
        t.reload_if_changed()
    }
}
pub use expensive_call_limiter::{evm_rpc_config, reload, EvmRpcConfig};
