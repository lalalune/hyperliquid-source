use node115_mixed_tuple_threshold::select;

/// Raw values at the two caller slices of 0x55ff9e0.
#[derive(Clone, Copy)]
pub enum CallerCheck {
    /// At 0x57ca43e, after the indirect call. Its result is supplied in RAX.
    ReturnedLimit { value: u64, limit: u64 },
    /// At 0x57ca874, from the qword at RSP + 0x90.
    Product(u64),
}

/// Apply the caller's range check and write the returned prefix on the
/// selector path. None means control leaves the slice before the selector.
/// The returned length distinguishes untouched storage from a zero payload.
pub fn write_checked_prefix(
    check: CallerCheck,
    a: [u32; 3],
    b: [u32; 3],
    t: u64,
    x: u64,
    c: u64,
    out: &mut [u8; 3],
) -> Option<usize> {
    let reaches_selector = match check {
        CallerCheck::ReturnedLimit { value, limit } => value <= limit,
        CallerCheck::Product(value) => (10_000_000_000..=500_000_000_000_000).contains(&value),
    };
    if !reaches_selector {
        return None;
    }

    let result = select(a, b, t, x, c);
    if result == 2 {
        out[..2].copy_from_slice(&0x1a2_u16.to_le_bytes());
        Some(2)
    } else {
        *out = [0x78, 0, result];
        Some(3)
    }
}
