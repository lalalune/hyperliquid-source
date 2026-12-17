//! NonceSetDe reader 0x17ca720, with the marker cache initially empty.

/// Decisions at the array reader's first depth check and reserve boundary.
/// Error numbers denote the byte at provider output +8 on status 1.
#[derive(Debug, PartialEq, Eq)]
pub enum ArrayPrefix {
    Error(u8),
    /// The separate call at 0x17cb49e, before decrement.
    ZeroDepth,
    /// Full element count and bounded initial allocation request.
    Enter {
        count: u32,
        reserve_bytes: u32,
    },
}

/// Advance the unread slice and depth through the array header only.
/// A short count consumes all its available bytes before returning error 1.
/// Other marker families are outside this model and return None without
/// changing either argument. No allocation or element decoding takes place.
pub fn read_array_prefix(input: &mut &[u8], depth: &mut u16) -> Option<ArrayPrefix> {
    let Some((&marker, tail)) = input.split_first() else {
        return Some(ArrayPrefix::Error(0));
    };
    let width = match marker {
        0x90..=0x9f => 0,
        0xdc => 2,
        0xdd => 4,
        _ => return None,
    };
    let Some((length, rest)) = tail.split_at_checked(width) else {
        *input = &tail[tail.len()..];
        return Some(ArrayPrefix::Error(1));
    };
    *input = rest;
    let count = if width == 0 {
        u32::from(marker & 15)
    } else {
        let mut bytes = [0; 4];
        bytes[4 - width..].copy_from_slice(length);
        u32::from_be_bytes(bytes)
    };
    let Some(next) = depth.checked_sub(1) else {
        return Some(ArrayPrefix::ZeroDepth);
    };
    *depth = next;
    Some(if next == 0 {
        ArrayPrefix::Error(8)
    } else {
        ArrayPrefix::Enter {
            count,
            reserve_bytes: count.min(131_072) * 8,
        }
    })
}
