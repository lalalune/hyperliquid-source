//! Guard inputs in node #115 callers 0x3bf2be0 and 0x3bf4430.
//! Names describe observed data flow. The meaning of the three tags is open.

pub(crate) fn tagged_user(tag: u8, id: u64) -> [u8; 20] {
    let mut user = [0; 20];
    user[0] = tag;
    user[12..].copy_from_slice(&id.to_be_bytes());
    user
}

/// 0x3bf421d: lookup is the first word at the non-null result of 0x4717150.
/// A present zero still selects the mapped tag.
pub fn lookup_user(original: u64, lookup: Option<u64>) -> [u8; 20] {
    match lookup {
        None => tagged_user(b'0', original),
        Some(mapped) => tagged_user(b'1', mapped),
    }
}

/// 0x3bf4603 and 0x3bf4778: consume already selected wei amounts.
/// The reporter is called on each carry, including after saturation.
pub fn entry_request(
    token: usize,
    amounts: impl IntoIterator<Item = u64>,
    mut report: impl FnMut(u32),
) -> ([u8; 20], u64) {
    let mut wei = 0u64;
    for amount in amounts {
        wei = wei.checked_add(amount).unwrap_or_else(|| {
            report(0);
            u64::MAX
        });
    }
    (tagged_user(b'2', token as u64), wei)
}
