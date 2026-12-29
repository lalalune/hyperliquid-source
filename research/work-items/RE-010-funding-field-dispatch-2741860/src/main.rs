#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    AssetToPremiums,
    OverrideImpactUsd,
    DefaultClamp,
    DefaultImpactUsd,
    HlOnlyPerps,
    UseBinanceFormula,
    PerpToFundingMultiplier,
    PerpToFundingInterestRate,
    PerpToFundingClamp,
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
        b"asset_to_premiums" => Parsed(Field::AssetToPremiums),
        b"override_impact_usd" => Parsed(Field::OverrideImpactUsd),
        b"default_clamp" => Parsed(Field::DefaultClamp),
        b"default_impact_usd" => Parsed(Field::DefaultImpactUsd),
        b"hl_only_perps" => Parsed(Field::HlOnlyPerps),
        b"use_binance_formula" => Parsed(Field::UseBinanceFormula),
        b"perp_to_funding_multiplier" => Parsed(Field::PerpToFundingMultiplier),
        b"perp_to_funding_interest_rate" => Parsed(Field::PerpToFundingInterestRate),
        b"perp_to_funding_clamp" => Parsed(Field::PerpToFundingClamp),
        _ => Parsed(Field::Ignore),
    }
}
