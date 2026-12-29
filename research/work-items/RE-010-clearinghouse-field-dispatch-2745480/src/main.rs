#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    UserToState,
    UsersWithPositions,
    CheckAllUsersForLiquidatables,
    AssetToOi,
    OpenOrderTracker,
    Ar,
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
        b"user_to_state" => Parsed(Field::UserToState),
        b"users_with_positions" => Parsed(Field::UsersWithPositions),
        b"check_all_users_for_liquidatables" => Parsed(Field::CheckAllUsersForLiquidatables),
        b"asset_to_oi" | b"asset_to_oi_szi" => Parsed(Field::AssetToOi),
        b"open_order_tracker" => Parsed(Field::OpenOrderTracker),
        b"ar" => Parsed(Field::Ar),
        _ => Parsed(Field::Ignore),
    }
}
