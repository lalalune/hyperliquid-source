#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    LastIndexUpdateTime,
    Token,
    P,
    Pc,
    M,
    SmallM,
    LegToState,
    YearlyRateCurve,
    OraclePx,
    Ltv,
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
        b"T" => Parsed(Field::LastIndexUpdateTime),
        b"last_index_update_time" => Parsed(Field::LastIndexUpdateTime),
        b"t" => Parsed(Field::Token),
        b"P" => Parsed(Field::P),
        b"pc" => Parsed(Field::Pc),
        b"M" => Parsed(Field::M),
        b"m" => Parsed(Field::SmallM),
        b"l" => Parsed(Field::LegToState),
        b"leg_to_state" => Parsed(Field::LegToState),
        b"y" => Parsed(Field::YearlyRateCurve),
        b"yearly_rate_curve" => Parsed(Field::YearlyRateCurve),
        b"o" => Parsed(Field::OraclePx),
        b"oracle_px" => Parsed(Field::OraclePx),
        b"v" => Parsed(Field::Ltv),
        b"ltv" => Parsed(Field::Ltv),
        _ => Parsed(Field::Ignore),
    }
}
