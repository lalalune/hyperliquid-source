//! Byte-level value encoders for the selected offline archive record format.

use std::fmt::{self, Write};

/// Write the archival `wei` field's quoted hexadecimal value from least-first limbs.
///
/// The highest nonzero limb is written without leading zeros. Each lower limb
/// is then written at full width, including zero limbs separating nonzero ones.
pub fn write_wei_json(out: &mut impl Write, limbs: [u64; 4]) -> fmt::Result {
    let top = limbs.iter().rposition(|&limb| limb != 0).unwrap_or(0);
    write!(out, "\"0x{:x}", limbs[top])?;
    for &limb in limbs[..top].iter().rev() {
        write!(out, "{limb:016x}")?;
    }
    out.write_char('"')
}
