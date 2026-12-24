// MIT. Build devices for the sz_text_3be4ba0 harness, not node source.
// Both functions stand in for node functions that #115 calls through GOT
// slots (0x64e0a70 -> 0x1506710 and 0x64e6468 -> 0x421e9d0). A separate
// crate makes rustc emit the same GOT calls; their bodies are not compared.
pub mod err;

use err::L1Error;
use rust_decimal::Decimal;

/// Stand-in for 0x1506710: f64 to its wire text (body not compared).
#[inline(never)]
pub fn wire_size(v: f64) -> String {
    let mut s = format!("{:.8}", v);
    while s.ends_with('0') {
        s.pop();
    }
    s
}

/// Stand-in for the l1-shared scaler 0x421e9d0 (body not compared). The
/// call passes a pointer to a copy of the decimal, a zero mode byte and
/// eight digits.
#[inline(never)]
pub fn scale(d: &Decimal, exact: bool, digits: u8) -> Result<u64, L1Error> {
    if exact || digits > 19 {
        return Err(L1Error::Bad);
    }
    Ok(d.mantissa() as u64)
}
