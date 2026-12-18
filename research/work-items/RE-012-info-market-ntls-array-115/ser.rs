// SPDX-License-Identifier: MIT
//! Adapted from the MIT RE-012-info-amount-chain-115 serializer and amount probe.
use serde::{Serialize, Serializer};
pub struct Amount(f64);
impl Serialize for Amount {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format_amount(self.0))
    }
}
#[no_mangle]
pub fn ntls(
    s: &mut serde_json::Serializer<&mut Vec<u8>>,
    rows: &Vec<(Dex, Amount)>,
) -> serde_json::Result<()> {
    s.collect_seq(rows)
}
#[no_mangle]
pub fn name(s: &mut serde_json::Serializer<&mut Vec<u8>>, name: &str) -> serde_json::Result<()> {
    s.serialize_str(name)
}
#[no_mangle]
pub fn describe(
    s: &mut serde_json::Serializer<&mut Vec<u8>>,
    name: &str,
) -> serde_json::Result<()> {
    s.collect_str(name)
}
// Adapted from RE-012-i3921-info-api-rebuild-amount-body/amount.rs (MIT).
#[no_mangle]
#[inline(never)]
pub fn format_amount(value: f64) -> String {
    let mut text = format!("{value:.10}");
    if text.is_empty() {
        return text;
    }
    while text.ends_with("0") && (text.len() == 1 || !text.ends_with(".0")) {
        text.truncate(text.len() - 1);
    }
    if text == "-0.0" {
        "0.0".to_owned()
    } else {
        text
    }
}
#[cfg(plain)]
type Dex = u8;
#[cfg(not(plain))]
#[derive(Serialize)]
#[cfg_attr(not(wrapped), serde(transparent))]
pub struct Dex(u8);
const _: () = {
    assert!(size_of::<(Dex, Amount)>() == 16);
    assert!(std::mem::offset_of!((Dex, Amount), 0) == 0);
    assert!(std::mem::offset_of!((Dex, Amount), 1) == 8);
};
