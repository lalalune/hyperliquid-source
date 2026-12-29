#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    Rates,
    Tiers,
    ReferralDiscount,
    ReferrerKeep,
    Destination,
    ExtraDestinationFractions,
    StakeDiscountTiers,
    WeighSpotVolumeDouble,
    Ignore,
}

#[repr(u8)]
pub enum FieldResult {
    Opaque([usize; 2]) = 0,
    Parsed(Field) = 9,
}

#[no_mangle]
pub fn target_fn(input: &[u8]) -> FieldResult {
    use FieldResult::Parsed;

    match input {
        b"rates" => Parsed(Field::Rates),
        b"tiers" => Parsed(Field::Tiers),
        b"referral_discount" => Parsed(Field::ReferralDiscount),
        b"referrer_keep" => Parsed(Field::ReferrerKeep),
        b"destination" => Parsed(Field::Destination),
        b"extra_destination_fractions" => Parsed(Field::ExtraDestinationFractions),
        b"stake_discount_tiers" => Parsed(Field::StakeDiscountTiers),
        b"weigh_spot_volume_double" => Parsed(Field::WeighSpotVolumeDouble),
        _ => Parsed(Field::Ignore),
    }
}
