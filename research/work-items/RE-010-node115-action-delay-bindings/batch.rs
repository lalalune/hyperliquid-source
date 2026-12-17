//! Native-layout comparison for the 80-byte rows at 0x41d5d10.
//! The verifier imports the active delay::ModifyWire in this crate.
use crate::delay::ModifyWire;

pub struct Batch(pub Vec<ModifyWire>);

// Only the 0x158 variant is constructed. The other alternatives model
// the error union's storage and drop obligation, with no field attribution.
#[repr(u16, align(16))]
pub enum LengthError<'a> {
    Opaque([u64; 13]),
    Owned(String),
    InvalidInputLength(&'a Batch) = 0x158,
}

#[inline(never)]
fn release(error: LengthError<'_>) {
    drop(error)
}

fn validate(batch: &Batch) -> Result<&[ModifyWire], LengthError<'_>> {
    if batch.0.len() > 10_000 {
        Err(LengthError::InvalidInputLength(batch))
    } else {
        Ok(&batch.0)
    }
}

fn check(rows: &[ModifyWire]) -> bool {
    let mut it = rows.iter();
    let first = match it.next().copied() {
        Some(row) if row.order.0[9] != 3 => row,
        _ => return false,
    };
    first.order.is_alo() && it.all(|row| row.order.is_alo())
}

#[inline(never)]
pub fn ext_order_is_alo_only(batch: &Batch) -> bool {
    match validate(batch) {
        Ok(rows) => check(rows),
        Err(e) => {
            release(e);
            false
        }
    }
}
