//! #115 outer row destruction at 0x5be0fe0. Addresses are opaque integers.
use super::{Guard, Table};

#[derive(Debug, PartialEq, Eq)]
pub struct SizedRelease {
    pub base: usize,
    pub bytes: usize,
    pub flags: u32,
}

/// Only the two initialized header words at row offsets 24 and 32 are needed.
/// Arithmetic follows the machine even for synthetic, wrapped headers.
#[inline]
pub fn slot_release(control: usize, mask: usize) -> Option<SizedRelease> {
    if mask == 0 {
        return None;
    }
    let data = mask.wrapping_mul(64);
    // One additional bucket with its tag, plus the replicated control group.
    let bytes = data.wrapping_add(mask).wrapping_add(65 + 16);
    if bytes == 0 {
        return None;
    }
    Some(SizedRelease {
        base: control.wrapping_sub(data).wrapping_sub(64),
        bytes,
        flags: if bytes < 16 { 4 } else { 0 },
    })
}

impl Guard<'_> {
    /// Look up the inner (control, mask) by reverse byte distance only for
    /// pending rows. Unallocated rows still consume one outer item.
    pub fn unwind_addresses(
        &mut self,
        mut header: impl FnMut(usize) -> (usize, usize),
        mut release: impl FnMut(SizedRelease),
    ) {
        self.unwind(Table::Addresses(&mut |distance, _, _| {
            let (control, mask) = header(distance);
            if let Some(request) = slot_release(control, mask) {
                release(request);
            }
        }));
    }
}
