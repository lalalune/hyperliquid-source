#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    TotalOiCap2,
    OiSzCapPerPerp,
    MaxTransferNtl2,
    MaxUnderInitialMarginTransferNtl2,
    DailyPxRange,
    MaxNUsersWithPositions,
    Ignore,
}

// Only Parsed is observed. The opaque alternative models an indirect
// return without assigning a meaning to any bytes beyond the field.
#[repr(u8)]
pub enum FieldResult {
    Opaque([usize; 2]) = 0,
    Parsed(Field) = 9,
}

#[no_mangle]
pub fn target_fn(input: &[u8]) -> FieldResult {
    use FieldResult::Parsed;

    match input {
        b"total_oi_cap2" => Parsed(Field::TotalOiCap2),
        b"oi_sz_cap_per_perp" => Parsed(Field::OiSzCapPerPerp),
        b"max_transfer_ntl2" => Parsed(Field::MaxTransferNtl2),
        b"max_under_initial_margin_transfer_ntl2" => Parsed(Field::MaxUnderInitialMarginTransferNtl2),
        b"daily_px_range" => Parsed(Field::DailyPxRange),
        b"max_n_users_with_positions" => Parsed(Field::MaxNUsersWithPositions),
        _ => Parsed(Field::Ignore),
    }
}
