//! ruint Uint<8, 1> (alloy U8) read from JSON text, compared with node #115 0x29fee40 and 0x29fe120.
//! Static analysis only: the probe is built, never run. MIT.
use ruint::Uint;
use std::hint::black_box;

pub type U8 = Uint<8, 1>;

/// serde_json::from_str instantiates <U8 as Deserialize>::deserialize for the StrRead deserializer;
/// its visitor's visit_str calls <U8 as FromStr>::from_str, which stays out of line in this unit.
pub fn de(s: &str) -> Option<U8> {
    serde_json::from_str::<U8>(s).ok()
}

fn main() {
    black_box(de as fn(&str) -> Option<U8>);
}
