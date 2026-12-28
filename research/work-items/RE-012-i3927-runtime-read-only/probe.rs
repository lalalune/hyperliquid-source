//! RE-012 #3927. Compile-only witnesses for the runtime's format templates and constants.

use std::fmt;

#[no_mangle]
pub fn forward(label: &str) -> String {
    format!("{label}_forwarder")
}

#[no_mangle]
pub fn logs(name: &str) -> String {
    format!("node_logs{}/{}", String::new(), name)
}

#[no_mangle]
pub fn show(x: &dyn fmt::Display) -> String {
    x.to_string()
}

#[no_mangle]
pub fn reach(unreachable: &[u64]) -> ! {
    panic!(
        "Unreachable peers were found. Do not run validator with current IP until all peers have added it to their firewalls. unreachable addresses: {:?}",
        unreachable
    )
}

// Hyper 0.14.29 server defaults, grouped by the info-server poll's 16-byte load.
#[no_mangle]
pub static H2_DEFAULTS: [u32; 4] = [1024 * 1024, 1024 * 1024, 16 * 1024, 16 << 20];

#[no_mangle]
pub static SATURATED_SECONDS: [f64; 2] = [u64::MAX as f64; 2];

#[no_mangle]
pub static NANOS_PER_SECOND: [f64; 2] = [1e9; 2];

#[no_mangle]
pub static ROUND_RATES: [f64; 4] = [0.6, 0.0, 0.001, 0.6];

#[no_mangle]
pub static ABCI_LATENCY: f64 = 0.06;
