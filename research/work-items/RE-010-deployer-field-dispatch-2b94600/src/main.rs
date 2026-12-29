#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    Name,
    FullName,
    Deployer,
    OracleUpdater,
    FeeRecipient,
    AssetToOiCap,
    SubDeployers,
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
        b"name" => Parsed(Field::Name),
        b"full_name" => Parsed(Field::FullName),
        b"deployer" => Parsed(Field::Deployer),
        b"oracle_updater" => Parsed(Field::OracleUpdater),
        b"fee_recipient" | b"override_fee_recipient" => Parsed(Field::FeeRecipient),
        b"asset_to_oi_cap" => Parsed(Field::AssetToOiCap),
        b"sub_deployers" => Parsed(Field::SubDeployers),
        _ => Parsed(Field::Ignore),
    }
}
