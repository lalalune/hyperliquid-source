#![forbid(unsafe_code)]
#[path = "../../../src/clearinghouse/src/margin_tiers.rs"]
pub mod margin_tiers;
#[path = "../../../src/clearinghouse/src/margin_resolver.rs"]
pub mod margin_resolver;

fn main() {
    std::hint::black_box((
        margin_resolver::resolve as *const (),
        margin_resolver::lookup as *const (),
    ));
}
