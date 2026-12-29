#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    AssetToRecentOi,
    OverrideMaxOiPerSecond,
    ResetRecentOiBucketGuard,
    AssetsAtOpenInterestCap,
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
        b"asset_to_recent_oi" => Parsed(Field::AssetToRecentOi),
        b"override_max_oi_per_second" => Parsed(Field::OverrideMaxOiPerSecond),
        b"reset_recent_oi_bucket_guard" => Parsed(Field::ResetRecentOiBucketGuard),
        b"assets_at_open_interest_cap" => Parsed(Field::AssetsAtOpenInterestCap),
        _ => Parsed(Field::Ignore),
    }
}
