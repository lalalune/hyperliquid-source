// SPDX-License-Identifier: MIT
// Error layout: the RE-005 / RE-001-i3925-vaults-error-drop model (112 bytes, 418 variants).
include!("tags.rs");

/// Stand-in for the #115 string-to-Decimal reader 0x43099f0 (its body is not modelled).
#[inline(never)]
pub fn parse_decimal(s: &str) -> Result<rust_decimal::Decimal, Error> {
    s.parse().map_err(|_| Error::E62(s.to_owned()))
}
