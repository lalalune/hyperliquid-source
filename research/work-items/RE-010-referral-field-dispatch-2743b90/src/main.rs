#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    Code,
    NRemainingInBucket,
    ReferralStates,
    Bucket,
    OverrideNPerBucket,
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
        b"code" => Parsed(Field::Code),
        b"c" => Parsed(Field::Code),
        b"n_remaining_in_bucket" => Parsed(Field::NRemainingInBucket),
        b"n" => Parsed(Field::NRemainingInBucket),
        b"referral_states" => Parsed(Field::ReferralStates),
        b"s" => Parsed(Field::ReferralStates),
        b"bucket" => Parsed(Field::Bucket),
        b"b" => Parsed(Field::Bucket),
        b"n_per_bucket" => Parsed(Field::OverrideNPerBucket),
        b"override_n_per_bucket" => Parsed(Field::OverrideNPerBucket),
        _ => Parsed(Field::Ignore),
    }
}
