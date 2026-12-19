use rate::{Spec, cadence};
#[path = "../../../src/node115-base/src/sleep_retry.rs"]
mod retry;
#[inline(never)]
pub fn run(spec: &Spec, name: &str, times: Option<&[f64]>) -> anyhow::Result<()> {
    retry::sleep_retry(|| spec.wait(), name, times)
}
/// The callers live in other units of the node; this module gives them their own unit.
pub mod ip {
    /// Stand-in for 0x26d4570, the attempt: read the address text and parse it.
    #[inline(never)]
    fn attempt() -> anyhow::Result<std::net::Ipv4Addr> {
        Ok(rate::address_text().parse::<std::net::Ipv4Addr>()?)
    }
    #[inline(never)]
    pub fn run_ip(name: &str, times: Option<&[f64]>) -> anyhow::Result<std::net::Ipv4Addr> {
        super::retry::sleep_retry(attempt, name, times)
    }
    /// A second caller, as in the node (0x2aec443 and 0x2cb7a63 both call 0x26a1f70).
    #[inline(never)]
    pub fn run_ip_again(times: Option<&[f64]>) -> anyhow::Result<std::net::Ipv4Addr> {
        super::retry::sleep_retry(attempt, "address", times)
    }
}
fn main() {
    std::hint::black_box(ip::run_ip as *const ());
    std::hint::black_box(ip::run_ip_again as *const ());
    std::hint::black_box(run as *const ());
}
