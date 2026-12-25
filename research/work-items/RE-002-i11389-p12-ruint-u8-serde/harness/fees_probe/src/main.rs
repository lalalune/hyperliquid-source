//! alloy_serde quantity fields of u128 read from JSON text: the ruint Uint<128, 2> reader they share is
//! compared with node #115 0x2a00130. Static analysis only: the probe is built, never run. MIT.
use std::hint::black_box;

pub mod tx {
    use serde::Deserialize;

    /// Four u128 fee fields as alloy RPC types declare them; all share <Uint<128, 2> as Deserialize>.
    #[derive(Deserialize)]
    pub struct Fees {
        #[serde(default, with = "alloy_serde::quantity::opt")]
        pub gas_price: Option<u128>,
        #[serde(default, with = "alloy_serde::quantity::opt")]
        pub max_fee_per_gas: Option<u128>,
        #[serde(with = "alloy_serde::quantity")]
        pub max_priority_fee_per_gas: u128,
        #[serde(with = "alloy_serde::quantity")]
        pub max_fee_per_blob_gas: u128,
    }

    /// A second user of <Uint<128, 2> as FromStr>, so the parser stays out of line.
    pub fn parse(s: &str) -> Option<ruint::Uint<128, 2>> {
        s.parse().ok()
    }
}

pub fn de(s: &str) -> Option<tx::Fees> {
    serde_json::from_str(s).ok()
}

fn main() {
    black_box(de as fn(&str) -> Option<tx::Fees>);
    black_box(tx::parse as fn(&str) -> Option<ruint::Uint<128, 2>>);
}
