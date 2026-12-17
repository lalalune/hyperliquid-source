#![forbid(unsafe_code)]
#[path = "../../../src/clearinghouse/src/oracle_notional.rs"]
pub mod oracle_notional;

fn main() {
    std::hint::black_box((
        oracle_notional::notional as *const (),
        oracle_notional::lookup as *const (),
    ));
}
