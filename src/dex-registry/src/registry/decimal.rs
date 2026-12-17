//! Decimal value handoff from the parser to the asset record and oracle.
use super::asset::{AssetFailure, AssetMetadata, AssetRecord};

/// Native decimal words in memory order: flags, high, low, middle.
/// Malformed flags are outside the parser contract. Fail closed for
/// synthetic inputs instead of silently discarding reserved bits.
fn scale_payload(payload: [u8; 16], digits: u8) -> Option<u64> {
    let bits = u128::from_le_bytes(payload);
    let flags = bits as u32;
    if flags & !0x80ff_0000 != 0 {
        return None;
    }
    let magnitude = ((bits >> 32) as u32 as u128) << 64 | (bits >> 64);
    let scale = (flags >> 16) as u8;
    if scale > 28 || flags >> 31 != 0 || digits > 6 {
        return None;
    }
    // Mode 2 rounds ties to even. A negative value can only round
    // to a negative integer or zero, both rejected by this caller.
    // Cancel matching powers of ten before scaling. Any product too
    // large for the native 96 bits here already exceeds the u64 cap.
    let units = if digits >= scale {
        magnitude * 10u128.pow((digits - scale).into())
    } else {
        let divisor = 10u128.pow((scale - digits).into());
        let whole = magnitude / divisor;
        let twice = (magnitude % divisor) * 2;
        whole + u128::from(twice > divisor || (twice == divisor && whole % 2 == 1))
    };
    (1..=0x7fff_ffff_ffff_fffe)
        .contains(&units)
        .then_some(units as u64)
}

impl AssetMetadata {
    /// Bind the conversion at 0x3c426e4. The selected row determines
    /// precision, including when a saturated ID refers to a prior row.
    pub fn register_parsed<E>(
        &mut self,
        record: AssetRecord,
        value: &[u8],
        contains_key: impl FnOnce(u32) -> bool,
        parse: impl FnOnce(&[u8]) -> Result<[u8; 16], E>,
    ) -> Result<[u64; 2], AssetFailure<E>> {
        self.register(
            record,
            value,
            contains_key,
            parse,
            |payload, mode, digits| {
                debug_assert_eq!(mode, 2);
                scale_payload(payload, digits)
            },
        )
    }
}

/// Parser at 0x43099f0. The supplied exact parser returns native-order
/// decimal bytes on success. The binary converter receives finite,
/// nonzero IEEE-754 bits and uses the two enabled conversion flags.
pub fn parse_value(
    text: &str,
    exact: impl FnOnce(&str) -> Option<[u8; 16]>,
    binary: impl FnOnce(u64) -> Option<[u8; 16]>,
) -> Result<[u8; 16], u16> {
    if let Some(payload) = exact(text) {
        return Ok(payload);
    }
    let number = text.parse::<f64>().map_err(|_| 0xb0u16)?;
    if !number.is_finite() {
        return Err(0xb0);
    }
    if number == 0.0 {
        let sign = u128::from(number.is_sign_negative()) << 31;
        return Ok(sign.to_le_bytes());
    }
    binary(number.to_bits()).ok_or(0xb0)
}

impl AssetMetadata {
    /// Preserve metadata validation order. Text failures precede push,
    /// whereas scaling failures roll the candidate record back.
    pub fn register_text(
        &mut self,
        record: AssetRecord,
        text: &str,
        contains_key: impl FnOnce(u32) -> bool,
        exact: impl FnOnce(&str) -> Option<[u8; 16]>,
        binary: impl FnOnce(u64) -> Option<[u8; 16]>,
    ) -> Result<[u64; 2], AssetFailure<u16>> {
        self.register_parsed(record, text.as_bytes(), contains_key, |_| {
            parse_value(text, exact, binary)
        })
    }
}
