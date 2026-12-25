//! Offline monomorphization probe only.
#![forbid(unsafe_code)]
#[path = "../../../src/node115-base/src/limited_display.rs"]
mod limited_display;
use limited_display::LimitedDisplay;
use gconst_gc::Chain;
use std::fmt::Debug;

pub fn chain_argument(c: &Chain) -> impl Debug + '_ {
    LimitedDisplay(c)
}

pub fn show(c: &Chain) -> String {
    format!("{:?}", chain_argument(c))
}

fn main() {
    for c in [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet] {
        println!("{}", show(std::hint::black_box(&c)));
        let direct: &dyn Debug = std::hint::black_box(&c);
        assert_eq!(format!("{direct:?}"), show(&c));
    }
}
