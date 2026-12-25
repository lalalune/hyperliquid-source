//! Mode four at the Exchange source-row call (0x5588a28).
use crate::transfer::Account;

/// Account constants tested at 0x421a520, in comparison order.
/// Only the effect on the reserve lookup is inferred here.
#[inline(never)]
pub fn skips_reserve(key: &Account) -> bool {
    key == b"\x01\x04\x61\xc1\x4e\x14\x6a\xc3\x5f\xe4\x22\x71\xbd\xc1\x13\x4e\xe3\x1c\x70\x3a"
        || key
            == b"\x31\xca\x83\x95\xcf\x83\x7d\xe0\x8b\x24\xda\x3f\x66\x0e\x77\x76\x1d\xfb\x97\x4b"
        || key
            == b"\x76\x84\x84\xf7\xe2\xeb\xb6\x75\xc5\x78\x38\x36\x6c\x02\xae\x99\xba\x2a\x9b\x08"
        || key
            == b"\xc6\x4c\xc0\x0b\x46\x10\x1b\xd4\x0a\xa1\xc3\x12\x11\x95\xe8\x5c\x0b\x09\x18\xd8"
        || key
            == b"\x07\xbe\xd5\xc0\x83\x06\xe0\x26\x79\x7e\x5e\xa9\x3c\x29\x3a\xbc\x56\x73\xc2\xad"
        || key
            == b"\x93\xe2\x55\x1d\x82\x1d\xda\x10\x80\xa3\x72\xf0\xb0\x4b\x86\x46\x83\x20\x33\x3d"
        || key
            == b"\xa1\x50\x99\xa3\x0b\xbf\x2e\x68\x94\x2d\x6f\x4c\x43\xd7\x0d\x04\xfa\xea\xb0\xa0"
        || key
            == b"\xdf\xc2\x4b\x07\x7b\xc1\x42\x5a\xd1\xde\xa7\x5b\xcb\x6f\x81\x58\xe1\x0d\xf3\x03"
}

/// Distinguishes the two checked conversions and overflow reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deduction {
    Summary,
    Reserve,
}

/// Signed input to amount::available. The caller ignores DL. The summary
/// callback includes state selection and takes the account, fixed mode and
/// byte from row +0x509. The reserve callback reads the entry at +0x48.
/// Err models a nonreturning conversion failure, never a zero balance.
pub fn source(
    key: &Account,
    option: u8,
    summary: impl FnOnce(&Account, u8, u8) -> (i64, u64),
    reserve: impl FnOnce(&Account) -> Option<u64>,
    mut report: impl FnMut(Deduction),
) -> Result<i64, Deduction> {
    let (value, cost) = summary(key, 4, option);
    let cost = i64::try_from(cost).map_err(|_| Deduction::Summary)?;
    let net = value.checked_sub(cost).unwrap_or_else(|| {
        report(Deduction::Summary);
        i64::MIN
    });
    if skips_reserve(key) {
        return Ok(net);
    }
    let held = i64::try_from(reserve(key).unwrap_or_default()).map_err(|_| Deduction::Reserve)?;
    // The conversion to binary64 precedes multiplication. A positive
    // product at or above 2^63 saturates on conversion back to i64.
    let scaled = (held as f64 * 1.01) as i64;
    Ok(net.checked_sub(scaled).unwrap_or_else(|| {
        report(Deduction::Reserve);
        i64::MIN
    }))
}
