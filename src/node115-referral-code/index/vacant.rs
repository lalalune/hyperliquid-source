//! Deque insertion arguments for a vacant registration, before moving slots.
use crate::{volume::SnapshotError, Address};

/// Snapshot addresses of the two independent copies, in allocation order.
/// For a nonempty code both must identify fresh disjoint storage containing
/// the requested bytes. For an empty code neither input is used.
#[derive(Clone, Copy)]
pub struct Copies {
    pub key: u64,
    pub value: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Rows {
    pub referrer: [u8; 104],
    pub code: [u8; 48],
}

/// Build the two records passed to 0x4548960 and 0x45479a0.
/// The caller supplies the inner handler's quota (zero for normal registration).
/// Padding at 20..24 and 44..48 is unspecified on target and zero here.
pub fn rows(user: Address, code: &str, quota: u64, copies: Copies) -> Result<Rows, SnapshotError> {
    let n = code.len() as u64;
    let Copies { key, value } = if n == 0 {
        Copies { key: 1, value: 1 }
    } else {
        if n > 100
            || copies.key == 0
            || copies.value == 0
            || copies.key.abs_diff(copies.value) < n
            || copies.key.max(copies.value).checked_add(n).is_none()
        {
            return Err(SnapshotError::InvalidLayout);
        }
        copies
    };
    let mut referrer = [0; 104];
    let mut reverse = [0; 48];
    referrer[..20].copy_from_slice(&user);
    reverse[24..44].copy_from_slice(&user);
    for (dst, pointer) in [(&mut referrer[24..48], value), (&mut reverse[..24], key)] {
        dst[..8].copy_from_slice(&n.to_le_bytes());
        dst[8..16].copy_from_slice(&pointer.to_le_bytes());
        dst[16..].copy_from_slice(&n.to_le_bytes());
    }
    // Empty history has a non-null four-aligned dangling pointer.
    referrer[56] = 4;
    referrer[96..].copy_from_slice(&quota.to_le_bytes());
    Ok(Rows {
        referrer,
        code: reverse,
    })
}
