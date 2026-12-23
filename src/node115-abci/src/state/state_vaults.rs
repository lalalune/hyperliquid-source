//! Native MessagePack fields of a #115 Vault. See
//! RE-010-node115-vault-withdrawal/lockup-wire for the paired read/write probes.

use super::state_guards::{GuardError, read_duration};
use super::state_scalars::Cursor;

/// Append Vault field 8 (0x28b9bfa → 0x293d950). Both encodings preserve
/// the binary64 word at +0x78. Validation occurs on read.
pub fn append_lockup_duration(out: &mut Vec<u8>, named: bool, seconds: f64) {
    if named {
        out.extend_from_slice(b"\xaflockup_duration");
    }
    out.push(0xcb);
    out.extend_from_slice(&seconds.to_be_bytes());
}

/// Read the required lockup value after the map key or at sequence index 8.
/// Both paths reach 0x2787a20. The number reader accepts integer and float
/// markers. Negative nonzero and nonfinite seconds fail before any conversion
/// to a time interval. Returns the original precision and bytes consumed.
pub fn decode_lockup_duration(bytes: &[u8]) -> Result<(f64, usize), GuardError> {
    let mut cursor = Cursor { bytes, at: 0 };
    let bits = read_duration(&mut cursor, None)?;
    Ok((f64::from_bits(bits), cursor.at))
}
