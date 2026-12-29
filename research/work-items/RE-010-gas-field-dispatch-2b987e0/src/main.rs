#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    BucketGuard,
    StartGasWei,
    EndGasWei,
    Token,
    InitialGasToLastAuctionGasRatio,
    MinGas,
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
        b"bucket_guard" => Parsed(Field::BucketGuard),
        b"start_gas_wei" => Parsed(Field::StartGasWei),
        b"end_gas_wei" => Parsed(Field::EndGasWei),
        b"token" => Parsed(Field::Token),
        b"initial_gas_to_last_auction_gas_ratio" => Parsed(Field::InitialGasToLastAuctionGasRatio),
        b"min_gas" => Parsed(Field::MinGas),
        _ => Parsed(Field::Ignore),
    }
}
