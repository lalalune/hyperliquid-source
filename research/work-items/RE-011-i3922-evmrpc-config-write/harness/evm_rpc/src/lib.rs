//! Stand-in for the evm_rpc crate of the node: EvmRpcConfig and its tracker (evm_rpc/src/expensive_call_limiter.rs).
pub mod duration {
    use serde::{Deserialize, Serialize};
    /// Seconds as f64. The node reader 0x17059e0 rejects non-finite or negative values with "invalid Duration" (0x452a10);
    /// this is the impl that RE-002-i3929-elf-json-locations/probe.rs matches there. Its own module is a build device:
    /// the newtype's Serialize then lands in another codegen unit (inference), and 0x175ef30 loads each f64 after the key
    /// write as the node does. The module path in the node is unknown.
    #[derive(Clone, Copy, Serialize)]
    pub struct Duration(pub f64);
    impl<'de> Deserialize<'de> for Duration {
        fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
            let value = f64::deserialize(de)?;
            if value.is_finite() && value >= 0.0 { Ok(Duration(value)) } else { Err(serde::de::Error::custom("invalid Duration")) }
        }
    }
}
pub mod expensive_call_limiter {
    use base::{file_mod_time_tracker::TrackedPath, FileModTimeTracker};
    use serde::{Deserialize, Serialize};
    pub use crate::duration::Duration;
    /// Round 7: the node visitor is "struct EvmRpcConfig" (0x480dfc) with the four field names at 0x480e73, in this
    /// order. 0x16e5710 builds the default 16, 0.15, 16, 5.0 in that order; the time limits are f64 seconds (0x3fc3333333333333) in the Duration newtype.
    #[derive(Deserialize, Serialize)]
    pub struct EvmRpcConfig {
        pub max_concurrent_expensive_calls: usize,
        pub expensive_call_time_limit: Duration,
        pub max_concurrent_get_logs_calls: usize,
        pub get_logs_time_limit: Duration,
    }

    /// The caller 0x175ceb0 (evm_rpc/src/expensive_call_limiter.rs:46:98) passes the path record with create = false
    /// and no capture.
    #[inline(never)]
    pub fn evm_rpc_config(file: TrackedPath) -> FileModTimeTracker<EvmRpcConfig> {
        FileModTimeTracker::load_or_default(file, || EvmRpcConfig {
            max_concurrent_expensive_calls: 16, expensive_call_time_limit: Duration(0.15),
            max_concurrent_get_logs_calls: 16, get_logs_time_limit: Duration(5.0) })
    }

    #[inline(never)]
    pub fn reload(t: &mut FileModTimeTracker<EvmRpcConfig>) -> bool {
        t.reload_if_changed()
    }
}
pub use expensive_call_limiter::{evm_rpc_config, reload, EvmRpcConfig};
