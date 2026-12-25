//! alloy-hardforks 0.4.12: the Hardfork vtable of &EthereumHardfork (auto_impl), compared with node 115
//! 0x5bd4370 (name) and 0x5bd4390 (boxed). The harness only gives the published crate a caller.
//! Static analysis only; never run. MIT.
use alloy_hardforks::{EthereumHardfork, Hardfork};
use std::hint::black_box;
static FORK: EthereumHardfork = EthereumHardfork::Prague;
fn main() {
    let f: &'static EthereumHardfork = black_box(&FORK);
    let d: &'static dyn Hardfork = Box::leak(black_box(Box::new(f) as Box<dyn Hardfork>));
    black_box(d.name());
    {
        let b = black_box(d.boxed());
        black_box(b.name());
    }
    let c: Box<dyn Hardfork> = black_box(dyn_clone::clone_box(d));
    black_box(c.name());
}
